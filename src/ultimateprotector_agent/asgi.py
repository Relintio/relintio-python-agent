from __future__ import annotations

import asyncio
import hashlib
import os
import threading
import time
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from .passport import clamp_ttl, mint_passport, verify_passport
from .client import ALLOW_SAMPLE_RATE, GeoLookupCache, UltimateProtectorClient, signed_json_request
from .obsidian import ObsidianInjector
from .utils import (
    cidr_match,
    compile_php_like_regex,
    detect_country,
    is_sensitive_request,
    is_static_request,
    normalize_ip,
    parse_cookie_header,
    should_protect_request,
)

ASGIApp = Callable[[Dict[str, Any], Callable[[], Awaitable[Dict[str, Any]]], Callable[[Dict[str, Any]], Awaitable[None]]], Awaitable[None]]

# The numbers this agent enforces with arrive in the policy.
#
# The rungs a score has to clear, what each signal adds to that score, the token
# bucket's refill and ceiling, its per-route multipliers and the camouflage
# tokens are delivered under `enforcement` in the ruleset the agent syncs, and
# none of them is held here. They are values on the control plane's side of the
# line, and this package is public.
#
# `_enforcement_block` is the only reader. What happens when a policy does not
# carry them is written there.
_DECOY_HTML = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Scheduled Maintenance</title><style>body{background:#0a0a0a;color:#aaa;font-family:system-ui;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}.box{text-align:center;max-width:480px}h1{font-size:1.5rem;color:#fff;margin:0 0 1rem}p{color:#666;font-size:.875rem}</style></head><body><div class="box"><h1>Scheduled Maintenance</h1><p>We are currently performing scheduled maintenance. Please try again later.</p><p style="color:#444;font-size:.75rem;margin-top:2rem">ETA: ~15 minutes</p></div></body></html>'

# Per-IP token-bucket state (module-level dict)
_rl_buckets: Dict[str, Dict[str, float]] = {}
_rl_last_evict: float = 0.0


def _enforcement_block(rules: Optional[Mapping[str, Any]], section: str) -> Any:
    """One section of the enforcement block of the synced policy.

    Returns None when the policy does not carry it, and every caller treats None
    as "this layer has nothing to enforce with" rather than substituting a value
    of its own. The agent syncs before it enforces and the control plane sends
    the block, so the None case is a cold process or an install pointed at a
    control plane that predates the field.

    Standing aside is the same posture the agent already takes when it holds no
    ruleset at all: it allows, and the layers that do have something to work
    with still run. A built-in default would be a second opinion about a
    customer's policy, applied without their having chosen it.
    """
    if not isinstance(rules, Mapping):
        return None

    block = rules.get("enforcement")
    if not isinstance(block, Mapping):
        return None

    value = block.get(section)

    return None if value in (None, [], {}) else value


def _score_thresholds(rules: Optional[Mapping[str, Any]]) -> Optional[Dict[str, float]]:
    """The ladder a score climbs, or None when the policy carries none."""
    tiers = _enforcement_block(rules, "thresholds")
    if not isinstance(tiers, Mapping):
        return None

    resolved: Dict[str, float] = {}
    for tier in ("SLOW", "CHALLENGE", "DECOY", "BLOCK"):
        value = tiers.get(tier)
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            return None
        resolved[tier] = float(value)

    return resolved


def _signal_scorer(rules: Optional[Mapping[str, Any]], tally: Dict[str, Any]) -> Callable[[str], None]:
    """A scorer bound to one policy's weight table.

    Returns a function that takes a reason code and, if the policy priced it,
    adds that price and records the code. A code the policy carries no weight
    for is neither scored nor recorded: a reason in an event log that
    contributed nothing reads as if the signal mattered, and the first thing
    anyone does with a reason code is ask what it cost.

    Because the lookup is by name, the control plane can retire a signal by
    dropping its entry and introduce one by adding an entry only the agents with
    a detector for it will ever ask about. Neither needs a coordinated release
    across the fleet.
    """
    weights = _enforcement_block(rules, "signal_weights")

    def award(reason: str) -> None:
        if not isinstance(weights, Mapping):
            return

        weight = weights.get(reason)
        if not isinstance(weight, (int, float)) or isinstance(weight, bool):
            return

        tally["score"] += weight
        tally["reasons"].append(reason)

    return award


def _route_multiplier(path: str, routes: Iterable[Any]) -> float:
    """The rate-limit multiplier for a route, from the policy's list.

    First prefix wins, so the order the control plane sent them in is the order
    they are tried in. Prefixes are compared rather than matched as expressions:
    a pattern from the network is not something this agent hands to the regex
    engine.
    """
    lower = path.lower()

    for route in routes:
        if not isinstance(route, Mapping):
            continue
        prefix = str(route.get("prefix") or "").lower()
        if prefix and lower.startswith(prefix):
            try:
                return float(route.get("multiplier", 1.0))
            except (TypeError, ValueError):
                return 1.0

    return 1.0


def _consume_token(ip: str, mult: float, rate: float, burst: float) -> bool:
    """Returns True if rate exceeded.

    `rate` and `burst` are the policy's refill and ceiling for this licence,
    scaled by the route's multiplier by the caller.
    """
    global _rl_last_evict
    now = time.monotonic()
    bucket = _rl_buckets.get(ip)
    if bucket is None:
        bucket = {"ts": now, "tokens": burst}
        _rl_buckets[ip] = bucket

    elapsed = now - bucket["ts"]
    added = elapsed * rate * mult
    bucket["tokens"] = min(burst * mult, bucket["tokens"] + added)
    bucket["ts"] = now

    if bucket["tokens"] >= 1:
        bucket["tokens"] -= 1
        exceeded = False
    else:
        exceeded = True

    # Evict stale entries every 5 minutes
    if now - _rl_last_evict > 300:
        _rl_last_evict = now
        stale = [k for k, v in _rl_buckets.items() if now - v["ts"] > 120]
        for k in stale:
            del _rl_buckets[k]

    return exceeded


def _score_request(headers: Dict[str, str], ua: str, method: str, path: str, ip: str, rules: Optional[Dict[str, Any]] = None) -> tuple:
    """Returns (score: int, reasons: list[str])."""
    tally: Dict[str, Any] = {"score": 0, "reasons": []}

    # What a signal is worth is policy. `award` is the only thing that moves the
    # score, so a policy carrying no weight table leaves every branch below
    # detecting exactly what it detected before and charging nothing for it.
    #
    # That reads like protection switched off and is not. It is the same
    # standing-aside the ladder already does: the rungs this total would be
    # compared against travel in the same block and are absent alongside the
    # weights, so a scored request had nothing to be judged against either way.
    # Every layer that is not this one still runs.
    award = _signal_scorer(rules, tally)

    # Token-bucket rate limit. The bucket's shape is policy, so a policy that
    # carries no limiter leaves this signal unread rather than metering the
    # caller against a rate nobody asked for.
    limiter = _enforcement_block(rules, "limiter")
    if isinstance(limiter, Mapping):
        rate = limiter.get("rate_per_sec")
        burst = limiter.get("burst")
        if isinstance(rate, (int, float)) and isinstance(burst, (int, float)):
            routes = limiter.get("route_multipliers")
            mult = _route_multiplier(path, routes if isinstance(routes, list) else [])
            if _consume_token(ip, mult, float(rate), float(burst)):
                award("rate_burst")

    # UA quality signals
    if not ua:
        award("ua_empty")
    elif len(ua) < 10:
        award("ua_too_short")

    # Missing Accept-Language
    if not headers.get("accept-language"):
        award("no_accept_language")

    # Missing or generic Accept
    accept = headers.get("accept", "")
    if not accept or accept == "*/*":
        award("generic_accept")

    # Connection: close
    if headers.get("connection", "").lower() == "close":
        award("conn_close")

    # POST with no Referer
    if method == "POST" and not headers.get("referer"):
        award("post_no_referer")

    # Scanner keyword match in UA (soft signal via scoring, not hard block)
    if rules and isinstance(rules, dict):
        scanner_keywords = rules.get("scanner_keywords")
        if isinstance(scanner_keywords, list) and scanner_keywords and ua:
            ua_lower = ua.lower()
            for kw in scanner_keywords:
                if isinstance(kw, str) and kw and kw.lower() in ua_lower:
                    award("scanner_keyword")
                    break

    return (max(0, min(100, int(tally["score"]))), tally["reasons"])


def extract_tls_fingerprint(scope: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Extract a TLS fingerprint from the ASGI scope (Uvicorn/Hypercorn extensions).

    Approximates JA3 by hashing: TLS version + cipher suite.
    Returns None if TLS info is not available (e.g. behind a reverse proxy).
    """
    try:
        extensions = scope.get("extensions") or {}
        tls_info = extensions.get("tls") or {}
        if not tls_info:
            return None

        protocol = str(tls_info.get("server_protocol") or tls_info.get("protocol") or "")
        cipher = str(tls_info.get("server_cipher") or tls_info.get("cipher") or "")
        version = str(tls_info.get("version") or protocol or "")

        if not cipher and not version:
            return None

        raw = f"{protocol}|{cipher}|{version}"
        fp_hash = hashlib.md5(raw.encode("utf-8")).hexdigest()

        # Flag if TLS version is below 1.2
        min_tls_ok = (not protocol) or protocol in ("TLSv1.3", "TLSv1.2")

        return {"hash": fp_hash, "version": protocol, "cipher": cipher, "min_tls_ok": min_tls_ok}
    except Exception:
        return None


def _evaluate_custom_waf_rules(waf_rules: List[Dict[str, Any]], ctx: Dict[str, Any], headers: Dict[str, str]) -> Optional[Dict[str, str]]:
    for rule in waf_rules:
        if not isinstance(rule, dict):
            continue
        rule_type = rule.get("type")
        value = rule.get("value")
        action = rule.get("action") or "block"
        if not rule_type or not value:
            continue

        try:
            if rule_type == "ip_block":
                if "/" in value:
                    if cidr_match(ctx["ip"], value):
                        return {"type": rule_type, "value": value, "action": action}
                elif ctx["ip"] == value:
                    return {"type": rule_type, "value": value, "action": action}
            
            elif rule_type == "path_block":
                pattern = value
                if not pattern.startswith("/") and not pattern.startswith("#") and not pattern.startswith("~"):
                    pattern = value
                re_obj = compile_php_like_regex(pattern)
                if re_obj and re_obj.search(ctx["path"]):
                    return {"type": rule_type, "value": value, "action": action}
            
            elif rule_type == "header_match":
                colon_idx = value.find(":")
                if colon_idx == -1:
                    if value.lower() in headers:
                        return {"type": rule_type, "value": value, "action": action}
                else:
                    header_name = value[:colon_idx].strip().lower()
                    header_val = value[colon_idx + 1:].strip().lower()
                    actual = headers.get(header_name, "").lower()
                    if actual and header_val in actual:
                        return {"type": rule_type, "value": value, "action": action}

            elif rule_type == "ua_block":
                if ctx["ua"] and value.lower() in ctx["ua"].lower():
                    return {"type": rule_type, "value": value, "action": action}
        except Exception:
            pass
    return None


class UltimateProtectorMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        *,
        license_key: str,
        api_url: str,
        sync_interval_seconds: int = 10,
        only_paths: Optional[List[str]] = None,
        except_paths: Optional[List[str]] = None,
        only_regex: Optional[str] = None,
    ) -> None:
        self.app = app
        self.license_key = str(license_key)
        self.api_url = str(api_url).rstrip("/")
        self.sync_interval_seconds = max(10, int(sync_interval_seconds))
        # Fixed, not a setting: see client.ALLOW_SAMPLE_RATE.
        self.allow_sample_rate = ALLOW_SAMPLE_RATE

        self.only_paths = [str(x) for x in only_paths] if only_paths else None
        self.except_paths = [str(x) for x in except_paths] if except_paths else None
        self.only_regex = str(only_regex) if only_regex else None

        self.client = UltimateProtectorClient(
            license_key=self.license_key,
            api_url=self.api_url,
            sync_interval_seconds=self.sync_interval_seconds,
        )

        self.obsidian = ObsidianInjector()

        self.geo_cache = GeoLookupCache(
            api_url=self.api_url,
            license_key=self.license_key,
        )

        self.passport_cookie_name = "relintio_passport"

        # Heartbeat: background-threaded ping every 5 minutes (non-blocking)
        self._heartbeat_interval = 300  # 5 minutes
        self._heartbeat_last_at = 0.0
        self._heartbeat_lock = threading.Lock()

    def _send_heartbeat_sync(self, domain: str) -> None:
        """Background-threaded heartbeat POST. Runs outside the event loop.

        Uses a synchronous HTTP client with a 2-second timeout.
        All errors are silently swallowed — heartbeat is best-effort.
        """
        try:
            import httpx as _httpx

            content, headers = signed_json_request({
                "license_key": self.license_key,
                "domain": domain,
                "agent_version": UltimateProtectorClient.agent_version,
                "agent_kind": UltimateProtectorClient.agent_kind,
                "timestamp": int(time.time()),
            }, self.license_key)
            with _httpx.Client(timeout=2.0) as client:
                client.post(self.api_url + "/agent/heartbeat", content=content, headers=headers)
        except Exception:
            pass

    def _maybe_heartbeat(self, domain: str) -> None:
        """Throttled heartbeat trigger. Spawns a daemon thread to avoid blocking."""
        now = time.monotonic()
        with self._heartbeat_lock:
            if (now - self._heartbeat_last_at) < self._heartbeat_interval:
                return
            self._heartbeat_last_at = now
        t = threading.Thread(target=self._send_heartbeat_sync, args=(domain,), daemon=True)
        t.start()

    async def __call__(self, scope: Dict[str, Any], receive: Callable[[], Awaitable[Dict[str, Any]]], send: Callable[[Dict[str, Any]], Awaitable[None]]):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "/")

        # Non-blocking heartbeat (threaded, throttled internally)
        _hb_headers = _headers_to_dict(scope.get("headers") or [])
        _hb_host = _hb_headers.get("host", "unknown").split(":")[0]
        self._maybe_heartbeat(_hb_host)

        if not should_protect_request(
            path=path,
            only_paths=self.only_paths,
            except_paths=self.except_paths,
            only_regex=self.only_regex,
        ):
            await self.app(scope, receive, send)
            return

        headers = _headers_to_dict(scope.get("headers") or [])
        method = str(scope.get("method") or "").upper()

        qs = scope.get("query_string") or b""
        query = _parse_query_string(qs)

        # up_token exchange (challenge success)
        up_token = query.get("up_token")
        if up_token:
            user_agent = headers.get("user-agent", "")
            accept_language = headers.get("accept-language", "")

            payload = verify_passport(up_token, self.license_key, user_agent, accept_language)
            if payload is None:
                # The only way to hold a valid token is to have just passed the
                # challenge, so an invalid one is a block.
                await _send_text(send, 403, "Invalid Token")
                return

            ttl = clamp_ttl(payload.get("ttl"))
            secure = _is_secure(scope, headers)
            set_cookie = _build_cookie(
                name=self.passport_cookie_name,
                value=mint_passport(ttl, self.license_key, user_agent, accept_language),
                max_age=ttl,
                secure=secure,
            )

            await _send_redirect(send, 302, _absolute_url(scope, headers, path), extra_headers=[(b"set-cookie", set_cookie.encode("utf-8"))])
            return

        cookies = parse_cookie_header(headers.get("cookie", ""))
        presented = cookies.get(self.passport_cookie_name, "")
        if presented and verify_passport(
            presented,
            self.license_key,
            headers.get("user-agent", ""),
            headers.get("accept-language", ""),
        ):
            ip = normalize_ip(_client_ip_from_scope(scope))
            ua = headers.get("user-agent", "")
            await self.client.log_allow_verified_human(
                ip=ip,
                ua=ua,
                method=method,
                host=headers.get("host", ""),
                path=path,
                country=detect_country(headers),
            )
            await self.app(scope, receive, send)
            return

        host = headers.get("host", "")
        domain = host.split(":")[0] if host else "unknown"

        try:
            rules = await self.client.get_rules(domain=domain)
        except Exception:
            # fail-open
            await self.app(scope, receive, send)
            return

        if self.client.status == "expired":
            await _send_html(send, 503, self.client.expired_html())
            return

        if not isinstance(rules, dict):
            await self.app(scope, receive, send)
            return

        # Check server-provided bypass_paths
        bypass_paths = rules.get("bypass_paths")
        if isinstance(bypass_paths, list) and bypass_paths:
            if not should_protect_request(
                path=path,
                only_paths=None,
                except_paths=bypass_paths,
                only_regex=None,
            ):
                await self.app(scope, receive, send)
                return

        is_curl_safe = False
        curl_safety_paths = rules.get("curl_safety_paths")
        if isinstance(curl_safety_paths, list) and curl_safety_paths:
            is_curl_safe = not should_protect_request(
                path=path,
                only_paths=None,
                except_paths=curl_safety_paths,
                only_regex=None,
            )

        # Obsidian hooks (response transform)
        send_wrapped = send
        if rules.get("obsidian_active"):
            send_wrapped = self.obsidian.wrap_send(send, rules)

        # Context
        ua = (headers.get("user-agent") or "")[: self.client.max_ua_length]
        country = detect_country(headers)
        origin = headers.get("origin", "")
        ref = headers.get("referer", "")

        remote_ip = normalize_ip(_client_ip_from_scope(scope))
        ip = _detect_client_ip(headers, rules, remote_ip)

        ctx = {
            "ip": ip,
            "ua": ua,
            "method": method,
            "host": host,
            "path": path,
            "country": country,
        }

        # L1.6 TLS fingerprint enforcement
        tls_fp = extract_tls_fingerprint(scope)
        if tls_fp:
            ctx["tls_hash"] = tls_fp["hash"]
            ctx["tls_version"] = tls_fp["version"]

            # Block outdated TLS versions (below 1.2)
            if not tls_fp["min_tls_ok"]:
                await self.client.log_block("TLS Version Too Low", "tls_version", ctx)
                await _respond_block(send_wrapped, rules, ip, "TLS Version Too Low")
                return

            # Check against known-bad fingerprints from intelligence
            bad_fps = rules.get("bad_tls_fingerprints")
            if isinstance(bad_fps, list) and tls_fp["hash"] in bad_fps:
                await self.client.log_block("Bad TLS Fingerprint", "bad_tls_fp", ctx)
                await _respond_block(send_wrapped, rules, ip, "Bad TLS Fingerprint")
                return

        # L-1 whitelist
        wl = rules.get("whitelist_ips")
        if isinstance(wl, list) and ip in wl:
            await self.client.log_allow("Whitelisted IP", None, ctx)
            await self.app(scope, receive, send_wrapped)
            return

        # L-0.5 Separated 6-class Bot & Scanner Policy (policy-layers-v2)
        if rules.get("bot_policy_explicit") and isinstance(rules.get("bot_policy"), dict):
            _sigs = rules.get("bot_signatures") if isinstance(rules.get("bot_signatures"), dict) else {}
            _ua_lc = (ua or "").lower()

            def _match_tok(key: str):
                tokens = _sigs.get(key) or []
                return next((t for t in tokens if t and str(t).lower() in _ua_lc), None)

            _matched = None
            _mal = _match_tok("malicious_scanner_tokens")
            if _mal:
                _matched = ("malicious_scanners", "malicious_scanner", _mal)
            elif _ua_lc:
                _search = _match_tok("google_search_tokens") or _match_tok("search_crawler_tokens")
                if _search:
                    _ok = await self.client.is_safe_seo_crawler(ua=ua, ip=ip, rules=rules)
                    if _ok:
                        _matched = ("search_crawlers", "search_crawler", _search)
                    else:
                        _matched = ("bad_bots", "bad_bot", f"Spoofed {_search}")
                else:
                    _ai = _match_tok("ai_bot_tokens")
                    _seo = None if _ai else _match_tok("seo_scanner_tokens")
                    _plat = None if (_ai or _seo) else _match_tok("platform_bot_tokens")
                    _bad = None if (_ai or _seo or _plat) else _match_tok("bad_bot_tokens")
                    if _ai:
                        _matched = ("ai_bots", "ai_bot", _ai)
                    elif _seo:
                        _matched = ("seo_scanners", "seo_scanner", _seo)
                    elif _plat:
                        _matched = ("platform_bots", "platform_bot", _plat)
                    elif _bad:
                        _matched = ("bad_bots", "bad_bot", _bad)

            if _matched:
                _cat, _prefix, _label = _matched
                _act = str(rules["bot_policy"].get(_cat, "allow")).lower()
                _code = f"{_prefix}_{_act}"
                if _act in ("allow", "log"):
                    await self.client.log_allow(f"{_cat} ({_label})", _code, ctx)
                    await self.app(scope, receive, send_wrapped)
                    return
                if _act == "challenge":
                    await self.client.log_block(f"{_cat} Challenged ({_label})", _code, ctx)
                    await _respond_soft_block(send_wrapped, rules, ip, f"{_cat} Challenged")
                    return
                await self.client.log_block(f"{_cat} Blocked ({_label})", _code, ctx)
                await _respond_block(send_wrapped, rules, ip, f"{_cat} Blocked")
                return
        elif rules.get("seo_safety_enabled"):
            ok = await self.client.is_safe_seo_crawler(ua=ua, ip=ip, rules=rules)
            if ok:
                await self.client.log_allow("SEO Safety", None, ctx)
                await self.app(scope, receive, send_wrapped)
                return
            # Social preview bots (Slack, Discord, Telegram, WhatsApp) use cloud
            # infra without consistent rDNS — allow by UA match when SEO is ON.
            _social_tokens = ["slackbot", "slack-imgproxy", "discordbot", "telegrambot", "whatsapp"]
            if any(t in ua.lower() for t in _social_tokens):
                await self.client.log_allow("SEO Safety (Social Preview)", None, ctx)
                await self.app(scope, receive, send_wrapped)
                return
        else:
            # SEO safety OFF: ALL bots are denied.
            # Verified real crawlers → soft block (no ban). Fakes → hard block (ban).
            _crawler_tokens = ["googlebot", "bingbot", "yandex", "baiduspider", "duckduckbot", "slurp", "applebot", "facebookexternalhit", "twitterbot", "linkedinbot", "pinterestbot"]
            _ua_lower = ua.lower()
            _matched_bot = next((t for t in _crawler_tokens if t in _ua_lower), None)
            if _matched_bot:
                _verified = await self.client.is_safe_seo_crawler(ua=ua, ip=ip, rules=rules)
                if _verified:
                    # Real crawler — soft block (no ban, just 403)
                    await self.client.log_block(f"SEO Disabled \u2014 Verified Crawler: {_matched_bot}", "seo_disabled_crawler", ctx)
                    await _respond_soft_block(send_wrapped, rules, ip, "SEO Disabled")
                    return
                # Fake crawler — hard block + ban
                await self.client.log_block(f"Fake Crawler: {_matched_bot}", "fake_crawler", ctx)
                await _respond_block(send_wrapped, rules, ip, "Fake Crawler Detected")
                return

        # L1 global blocklist
        if self.client.is_globally_blocked_ip(rules, ip):
            await self.client.log_block("Global Blocklist", "global_blocklist", ctx)
            await _respond_block(send_wrapped, rules, ip, "Global Blocklist")
            return

        # Geo fallback — always resolve country via API when CDN headers are absent
        if country == "XX":
            try:
                country = await self.geo_cache.lookup(ip)
                ctx["country"] = country
            except Exception:
                pass  # fail-open: keep XX

        # L2 geo firewall. Denied without escalating, so a real visitor who is
        # travelling or on a VPN still has a way back in.
        block_geo = rules.get("block_geo")
        if isinstance(block_geo, list) and block_geo:
            is_whitelist = (rules.get("geo_mode") or "blacklist") == "whitelist"
            in_list = country in block_geo
            if (is_whitelist and not in_list) or ((not is_whitelist) and in_list):
                await self.client.log_block("Geo Firewall", "geo_soft", ctx)
                await _respond_geo_block(send_wrapped, str(headers.get("host") or "this service"), str(scope.get("path") or "/"))
                return

        # L2.5 CIDR infrastructure blocking
        if self.client.in_blocked_cidr(rules, ip):
            await self.client.log_block("Blocked CIDR", "blocked_cidr", ctx)
            await _respond_block(send_wrapped, rules, ip, "Blocked CIDR")
            return

        # L2.7 Honeypot header detection
        honeypot_headers = rules.get("honeypot_headers")
        if isinstance(honeypot_headers, list) and honeypot_headers:
            for hp_header in honeypot_headers:
                hp_key = str(hp_header).lower() if hp_header else ""
                if hp_key and headers.get(hp_key):
                    await self.client.log_block("Honeypot Header", "honeypot_header", ctx)
                    await _respond_block(send_wrapped, rules, ip, "Honeypot Header")
                    return

        # L3 scanner UAs
        if not is_curl_safe:
            scanner_uas = rules.get("scanner_uas")
            if isinstance(scanner_uas, list):
                ua_lower = ua.lower()
                for bad in scanner_uas:
                    if isinstance(bad, str) and bad and bad.lower() in ua_lower:
                        await self.client.log_block("Bot Signature", "bot_signature", ctx)
                        await _respond_block(send_wrapped, rules, ip, "Bot Signature")
                        return

            # L3 bot regex
            bot_ua_regex = rules.get("bot_ua_regex")
            if isinstance(bot_ua_regex, str) and bot_ua_regex:
                re_obj = compile_php_like_regex(bot_ua_regex)
                if re_obj and re_obj.search(ua):
                    await self.client.log_block("Bot Regex", "bot_regex", ctx)
                    await _respond_block(send_wrapped, rules, ip, "Bot Regex")
                    return

        # L4 VPN shield (heuristics)
        if rules.get("block_vpn"):
            uri = _absolute_url(scope, headers, path)
            is_asset = is_static_request(uri)

            # The published provider prefixes answer first and cost a probe
            # against an index built once per ruleset, which takes the reverse
            # DNS lookup below off the request path entirely rather than merely
            # shortening it. The outcome is the one this agent already reached
            # for a proxy name, so a customer's event log does not move: this
            # runtime challenges where the compiled engine blocks, which
            # predates the published sets and is documented as a divergence.
            #
            # Not read for a static asset, for the same reason the lookup is
            # not: the page that referenced it already answered the question,
            # and a page with forty images would otherwise be forty verdicts.
            published = (not is_asset) and self.client.published_provider(rules, ip)

            if published:
                await self.client.log_challenge("Challenge", "challenge", ctx)
                if await _respond_challenge(send_wrapped, scope, headers, self.license_key, self.api_url):
                    return
                # The licence's own `allow` fallback: no challenge was asked
                # for, so this visitor carries on. Nothing below is re-asked,
                # because the shield has already answered and a lookup here
                # would be paid for an answer that cannot change the outcome.

            do_rdns = (not published) and (not is_asset) and method != "HEAD" and is_sensitive_request(method, uri)
            hostname = None
            if do_rdns:
                hostname = await self.client.rdns_lookup(ip)

            if hostname and hostname != ip:
                proxy_domains = rules.get("proxy_domains")
                if isinstance(proxy_domains, list):
                    hn = hostname.lower()
                    for d in proxy_domains:
                        if isinstance(d, str) and d and d.lower() in hn:
                            await self.client.log_challenge("Challenge", "challenge", ctx)
                            if await _respond_challenge(send_wrapped, scope, headers, self.license_key, self.api_url):
                                return
                            # The licence's own `allow` fallback: no challenge
                            # was asked for, so this visitor carries on.
                            break

                banned_isps = rules.get("banned_isps")
                if isinstance(banned_isps, list):
                    hn = hostname.lower()
                    for s in banned_isps:
                        if isinstance(s, str) and s and s.lower() in hn:
                            await self.client.log_block("Banned ISP", "banned_isp", ctx)
                            await _respond_block(send_wrapped, rules, ip, "Banned ISP")
                            return

                banned_asns = rules.get("banned_asns")
                if isinstance(banned_asns, list):
                    hn = hostname.lower()
                    for s in banned_asns:
                        if isinstance(s, str) and s and s.lower() in hn:
                            await self.client.log_block("Banned ASN", "banned_asn", ctx)
                            await _respond_block(send_wrapped, rules, ip, "Banned ASN")
                            return

        # L5 referrer security
        banned_ref = rules.get("banned_referrers")
        if isinstance(banned_ref, list) and banned_ref:
            if method == "POST" and not ref and not origin:
                await self.client.log_challenge("Challenge", "challenge", ctx)
                if await _respond_challenge(send_wrapped, scope, headers, self.license_key, self.api_url):
                    return

            if ref:
                # protocol mismatch detection (https site with http referrer)
                try:
                    from urllib.parse import urlparse

                    ru = urlparse(ref)
                    ref_host = ru.netloc
                    ref_scheme = ru.scheme
                    is_https = _is_secure(scope, headers)
                    if ref_host == host and is_https and ref_scheme == "http":
                        await self.client.log_block("Header Spoofing", None, ctx)
                        await _respond_block(send_wrapped, rules, ip, "Header Spoofing")
                        return
                except Exception:
                    pass

                ref_lower = ref.lower()
                for bad in banned_ref:
                    if isinstance(bad, str) and bad and bad.lower() in ref_lower:
                        await self.client.log_block("Bad Referrer", "bad_referrer", ctx)
                        await _respond_block(send_wrapped, rules, ip, "Bad Referrer")
                        return

        # L5.5 Custom WAF rules
        custom_waf_rules = rules.get("custom_waf_rules")
        if isinstance(custom_waf_rules, list) and custom_waf_rules:
            waf_result = _evaluate_custom_waf_rules(custom_waf_rules, ctx, headers)
            if waf_result:
                if waf_result["action"] == "block":
                    await self.client.log_block(f"Custom WAF: {waf_result['type']}", "custom_waf", ctx)
                    await _respond_block(send_wrapped, rules, ip, "Custom WAF Rule")
                    return
                elif waf_result["action"] == "challenge":
                    await self.client.log_challenge(f"Custom WAF: {waf_result['type']}", "custom_waf", ctx)
                    if await _respond_challenge(send_wrapped, scope, headers, self.license_key, self.api_url):
                        return
                elif waf_result["action"] == "log":
                    await self.client.log_allow(f"Custom WAF (log-only): {waf_result['type']}", "custom_waf_log", ctx)

        # The ladder the policy resolved for this licence. Sensitivity does not
        # turn anything on or off: it moves these rungs, so a stricter setting
        # makes the same evidence cost more. A policy with no ladder in it
        # leaves this layer out, and every layer above it has already run.
        thresholds = _score_thresholds(rules)

        if not is_curl_safe and thresholds is not None:
            # --- Deep Scan: Additive Scoring Engine ---
            risk_score, score_reasons = _score_request(headers, ua, method, path, ip, rules)
            ctx["risk_score"] = risk_score

            if risk_score >= thresholds["BLOCK"]:
                await self.client.log_block(
                    f"High Risk Score ({risk_score}): {', '.join(score_reasons)}", "high_risk_score", ctx
                )
                await _respond_block(send_wrapped, rules, ip, "Risk Assessment")
                return
            if risk_score >= thresholds["DECOY"]:
                await self.client.log_block(
                    f"Decoy Score ({risk_score}): {', '.join(score_reasons)}", "decoy", ctx
                )
                await _respond_decoy(send_wrapped, rules)
                return
            if risk_score >= thresholds["CHALLENGE"]:
                await self.client.log_challenge(
                    f"Challenge Score ({risk_score}): {', '.join(score_reasons)}", "challenge_score", ctx
                )
                if await _respond_challenge(send_wrapped, scope, headers, self.license_key, self.api_url):
                    return
            if risk_score >= thresholds["SLOW"]:
                await self.client.log_challenge(
                    f"Slow Score ({risk_score}): {', '.join(score_reasons)}", "slow", ctx
                )
                await asyncio.sleep(2.0)
                # continues to allow after delay

        await self.client.log_allow("Clean Traffic", None, ctx)
        await self.app(scope, receive, send_wrapped)


def _headers_to_dict(headers: Iterable[Tuple[bytes, bytes]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in headers:
        out[k.decode("latin-1").lower()] = v.decode("latin-1")
    return out


def _parse_query_string(qs: bytes) -> Dict[str, str]:
    if not qs:
        return {}
    from urllib.parse import parse_qs

    parsed = parse_qs(qs.decode("latin-1"), keep_blank_values=True)
    return {k: (v[0] if v else "") for k, v in parsed.items()}


def _client_ip_from_scope(scope: Mapping[str, Any]) -> str:
    client = scope.get("client")
    if isinstance(client, (list, tuple)) and client:
        return str(client[0])
    return ""


def _is_secure(scope: Mapping[str, Any], headers: Mapping[str, str]) -> bool:
    xf = headers.get("x-forwarded-proto", "")
    if "https" in xf:
        return True
    return str(scope.get("scheme") or "").lower() == "https"


def _absolute_url(scope: Mapping[str, Any], headers: Mapping[str, str], path: str) -> str:
    scheme = "https" if _is_secure(scope, headers) else "http"
    host = headers.get("host", "") or "localhost"
    return f"{scheme}://{host}{path}"


def _detect_client_ip(headers: Mapping[str, str], rules: Mapping[str, Any], remote_ip: str) -> str:
    ip = normalize_ip(remote_ip) or "0.0.0.0"

    cf_ranges = rules.get("cloudflare_cidrs")
    if isinstance(cf_ranges, list) and cf_ranges:
        for cidr in cf_ranges:
            if isinstance(cidr, str) and cidr and cidr_match(ip, cidr):
                cf_ip = normalize_ip(headers.get("cf-connecting-ip", ""))
                if cf_ip:
                    return cf_ip

                xff = headers.get("x-forwarded-for", "")
                if xff:
                    first = normalize_ip(xff.split(",")[0].strip())
                    if first:
                        return first
                break

    # fallback
    return ip


def _build_cookie(*, name: str, value: str, max_age: int, secure: bool) -> str:
    base = f"{name}={value}; Path=/; Max-Age={int(max_age)}; HttpOnly; SameSite=Lax"
    return base + ("; Secure" if secure else "")


async def _send_text(send: Callable[[Dict[str, Any]], Awaitable[None]], status: int, text: str):
    await send({
        "type": "http.response.start",
        "status": int(status),
        "headers": [(b"content-type", b"text/plain; charset=utf-8")],
    })
    await send({
        "type": "http.response.body",
        "body": text.encode("utf-8"),
        "more_body": False,
    })


async def _send_html(send: Callable[[Dict[str, Any]], Awaitable[None]], status: int, html: str):
    await send({
        "type": "http.response.start",
        "status": int(status),
        "headers": [(b"content-type", b"text/html; charset=utf-8")],
    })
    await send({
        "type": "http.response.body",
        "body": html.encode("utf-8"),
        "more_body": False,
    })


async def _send_redirect(send: Callable[[Dict[str, Any]], Awaitable[None]], status: int, location: str, *, extra_headers: Optional[List[Tuple[bytes, bytes]]] = None):
    headers: List[Tuple[bytes, bytes]] = [(b"location", location.encode("utf-8"))]
    if extra_headers:
        headers.extend(extra_headers)
    await send({
        "type": "http.response.start",
        "status": int(status),
        "headers": headers,
    })
    await send({
        "type": "http.response.body",
        "body": b"",
        "more_body": False,
    })


async def _start_challenge(license_key: str, api_url: str, return_url: str) -> Tuple[str, Optional[str]]:
    """Ask the control plane to start a challenge.

    Three outcomes, not two. Returns one of:

      ("redirect", location)          — a token came back.
      ("disabled", "allow"|"block")   — a policy answer carrying its fallback.
      ("unavailable", None)           — the call failed, or answered with
                                        something there is nothing to do with.

    Reading only the token collapses the first two, and a customer who switched
    the challenge off is then blocked by the agent anyway.
    """
    from urllib.parse import urlencode, urlsplit, urlunsplit

    try:
        import httpx

        # Signed like the ingest calls: an unsigned init would be rejected and
        # turn every challenge into a hard 403.
        content, signed_headers = signed_json_request(
            {"license_key": license_key, "return_url": return_url}, license_key
        )
        async with httpx.AsyncClient(timeout=2.0) as client:
            r = await client.post(
                api_url.rstrip("/") + "/agent/challenge/init", content=content, headers=signed_headers
            )
            if not (200 <= r.status_code < 300):
                return "unavailable", None

            data = r.json()
            if not isinstance(data, dict):
                return "unavailable", None

            # The licence has the challenge turned off, or the plan does not
            # include it. That is a policy answer rather than an outage, which
            # is why it arrives as a 200, and it carries what to do instead.
            # `allow` is the only value that clears it, so a fallback that is
            # missing or that this agent cannot read blocks — the platform's
            # own default.
            if data.get("status") == "challenge_disabled":
                return "disabled", "allow" if data.get("fallback") == "allow" else "block"

            # An absolute URL from the control plane wins, and is read before
            # the token: a response may legitimately carry one without the other.
            value = data.get("challenge_url")
            if isinstance(value, str) and value.startswith(("https://", "http://")):
                return "redirect", value

            token = data.get("token")
            if not isinstance(token, str) or len(token) <= 20:
                return "unavailable", None

            # Opaque token rather than the licence key, which must not reach a
            # URL or an access log.
            parsed = urlsplit(api_url)
            host = parsed.hostname or ""
            if host.lower().startswith("api."):
                host = host[4:]
            netloc = host + ((":" + str(parsed.port)) if parsed.port else "")
            base_url = urlunsplit((parsed.scheme, netloc, "", "", "")).rstrip("/")

            return "redirect", base_url + "/security-check?" + urlencode({"token": token})
    except Exception:
        return "unavailable", None


async def _respond_challenge(send: Callable[[Dict[str, Any]], Awaitable[None]], scope: Mapping[str, Any], headers: Mapping[str, str], license_key: str, api_url: str) -> bool:
    """Answer a visitor the engine decided to challenge.

    Returns True when the visitor has been answered and the caller must stop,
    and False only on the licence's own `allow` fallback — the one case where a
    visitor in the challenge band carries on down the pipeline. Every caller
    branches on this, so returning False without meaning it drops the request.
    """
    current_url = _absolute_url(scope, headers, str(scope.get("path") or "/"))

    kind, detail = await _start_challenge(license_key, api_url, current_url)

    if kind == "redirect":
        await _send_redirect(send, 302, str(detail))
        return True

    if kind == "disabled":
        if detail == "allow":
            return False

        await _send_html(send, 403, _branded_block_html("0.0.0.0", "Challenge Disabled"))
        return True

    # No challenge was issued, so nothing was passed. The traffic that reaches
    # here is by definition traffic the engine already judged suspicious enough
    # to challenge, and an unreachable token service must not be the way in.
    # The block page also keeps the licence key out of the URL.
    await _send_html(send, 403, _branded_block_html("0.0.0.0", "Verification Required"))
    return True


async def _respond_decoy(send: Callable[[Dict[str, Any]], Awaitable[None]], rules: Mapping[str, Any]):
    html = rules.get("cloak_html") if isinstance(rules.get("cloak_html"), str) and rules.get("cloak_html") else _DECOY_HTML
    await _send_html(send, 200, html)


async def _respond_block(send: Callable[[Dict[str, Any]], Awaitable[None]], rules: Mapping[str, Any], ip: str, reason: str):
    cloak_html = rules.get("cloak_html")
    if isinstance(cloak_html, str) and cloak_html:
        await _send_html(send, 200, cloak_html)
        return

    await _send_html(send, 403, _branded_block_html(ip, reason))


async def _respond_soft_block(send: Callable[[Dict[str, Any]], Awaitable[None]], rules: Mapping[str, Any], ip: str, reason: str):
    """Same visual as _respond_block, for denials the server records without escalating."""
    cloak_html = rules.get("cloak_html")
    if isinstance(cloak_html, str) and cloak_html:
        await _send_html(send, 200, cloak_html)
        return

    await _send_html(send, 403, _branded_block_html(ip, reason))


async def _respond_geo_block(send: Callable[[Dict[str, Any]], Awaitable[None]], host: str, path: str):
    """Render a geo-only policy notice without implying malicious activity."""
    import html

    reference = "RL-" + os.urandom(8).hex().upper()
    safe_host = html.escape(host)
    safe_path = html.escape(path)
    document = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="robots" content="noindex,nofollow,noarchive"><title>Access unavailable</title>'
        '<style>*{box-sizing:border-box}html,body{margin:0;min-height:100%;background:#f7f7f5;color:#151515}body{font-family:Arial,Helvetica,sans-serif;border-top:3px solid #f0b90b}.wrap{width:min(920px,calc(100% - 48px));margin:0 auto;padding:64px 0 80px}.brand{display:flex;align-items:center;gap:10px;margin-bottom:72px;font-size:12px;font-weight:800;letter-spacing:.14em}.mark{display:grid;place-items:center;width:26px;height:26px;background:#f0b90b;color:#151515;font-size:13px;font-weight:900}.eyebrow{margin:0 0 18px;color:#777;font-size:11px;font-weight:700;letter-spacing:.12em;text-transform:uppercase}h1{max-width:680px;margin:0;font-size:clamp(38px,6vw,68px);line-height:1.02;letter-spacing:-.045em;font-weight:700}.lead{max-width:620px;margin:28px 0 0;color:#555;font-size:16px;line-height:1.7}.details{max-width:720px;margin-top:56px;padding-top:20px;border-top:1px solid #d8d8d3;font-family:SFMono-Regular,Consolas,"Liberation Mono",monospace;font-size:12px;line-height:1.8;color:#676767}.row{display:grid;grid-template-columns:100px minmax(0,1fr);gap:16px}.value{color:#202020;overflow-wrap:anywhere}.foot{margin-top:64px;color:#8a8a86;font-size:12px;line-height:1.6}.foot strong{color:#3a3a38}@media(max-width:600px){.wrap{width:min(100% - 32px,920px);padding-top:38px}.brand{margin-bottom:52px}.details{margin-top:42px}.row{grid-template-columns:1fr;gap:2px;margin-bottom:10px}}</style></head>'
        '<body><main class="wrap"><div class="brand"><span class="mark">R</span><span>RELINTIO</span></div>'
        '<p class="eyebrow">Regional access policy</p><h1>Access is unavailable from your region.</h1>'
        '<p class="lead">The owner of this service has limited where it can be accessed. Your request was not classified as malicious, and no permanent block was created.</p>'
        f'<div class="details"><div class="row"><span>Service</span><span class="value">{safe_host}</span></div>'
        f'<div class="row"><span>Request</span><span class="value">{safe_path}</span></div>'
        f'<div class="row"><span>Reference</span><span class="value">{reference}</span></div></div>'
        '<p class="foot">If you believe this restriction is unintended, contact the service owner and include the reference above.<br><strong>Policy enforcement by Relintio.</strong></p>'
        '</main></body></html>'
    )
    await send({
        "type": "http.response.start",
        "status": 403,
        "headers": [
            (b"content-type", b"text/html; charset=utf-8"),
            (b"cache-control", b"no-store, private"),
            (b"x-robots-tag", b"noindex, nofollow, noarchive"),
        ],
    })
    await send({"type": "http.response.body", "body": document.encode("utf-8"), "more_body": False})


def _branded_block_html(ip: str, reason: str) -> str:
    import html
    from datetime import datetime, timezone

    rid = "RAY-" + os.urandom(6).hex()
    t = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    safe_ip = html.escape(ip)
    safe_reason = html.escape(reason)
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Access Denied \u2014 Relintio</title>'
        '<style>*{margin:0;padding:0;box-sizing:border-box}body{background:#08080c;color:#d4d4d8;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;overflow:hidden}.bg{position:fixed;inset:0;z-index:0}.bg::before{content:"";position:absolute;top:-50%;left:-50%;width:200%;height:200%;background:radial-gradient(ellipse at 30% 20%,rgba(99,102,241,.08) 0%,transparent 60%),radial-gradient(ellipse at 70% 80%,rgba(244,63,94,.06) 0%,transparent 60%);animation:drift 20s ease-in-out infinite alternate}@keyframes drift{0%{transform:translate(0,0) rotate(0deg)}100%{transform:translate(30px,-20px) rotate(2deg)}}.card{position:relative;z-index:1;max-width:520px;width:90%;background:rgba(15,15,20,.85);border:1px solid rgba(255,255,255,.08);border-radius:20px;padding:48px 40px;text-align:center;backdrop-filter:blur(40px);-webkit-backdrop-filter:blur(40px);box-shadow:0 25px 50px -12px rgba(0,0,0,.6),inset 0 1px 0 rgba(255,255,255,.05)}.shield{width:64px;height:64px;margin:0 auto 24px;position:relative}.shield svg{width:100%;height:100%;filter:drop-shadow(0 0 20px rgba(99,102,241,.3))}.shield::after{content:"";position:absolute;inset:-4px;border-radius:50%;background:conic-gradient(from 0deg,transparent 0%,rgba(99,102,241,.4) 25%,transparent 50%,rgba(244,63,94,.4) 75%,transparent 100%);animation:spin 3s linear infinite;mask:radial-gradient(farthest-side,transparent calc(100% - 2px),#000 calc(100% - 2px));-webkit-mask:radial-gradient(farthest-side,transparent calc(100% - 2px),#000 calc(100% - 2px))}@keyframes spin{to{transform:rotate(360deg)}}h1{font-size:24px;font-weight:700;color:#fff;margin-bottom:8px;letter-spacing:-.02em}.subtitle{font-size:15px;color:#71717a;line-height:1.5;margin-bottom:32px}.meta{background:rgba(0,0,0,.4);border:1px solid rgba(255,255,255,.06);border-radius:12px;padding:16px 20px;text-align:left;font-family:"SF Mono","Cascadia Code","Fira Code",monospace;font-size:12px;color:#52525b}.meta .row{display:flex;justify-content:space-between;padding:4px 0}.meta .row+.row{border-top:1px solid rgba(255,255,255,.04)}.meta .label{color:#71717a}.meta .value{color:#a1a1aa;text-align:right;max-width:60%;word-break:break-all}.footer{margin-top:32px;font-size:11px;color:#3f3f46}.footer a{color:#6366f1;text-decoration:none;font-weight:500}.footer a:hover{text-decoration:underline}@media(max-width:480px){.card{padding:32px 24px}h1{font-size:20px}}</style></head>'
        '<body><div class="bg"></div><div class="card"><div class="shield">'
        '<svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M12 2L3 7v5c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" fill="url(#g)" opacity=".15"/><path d="M12 2L3 7v5c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" stroke="url(#g)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M9 12l2 2 4-4" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><defs><linearGradient id="g" x1="3" y1="2" x2="21" y2="24" gradientUnits="userSpaceOnUse"><stop stop-color="#818cf8"/><stop offset="1" stop-color="#f43f5e"/></linearGradient></defs></svg>'
        '</div><h1>Access Denied</h1><p class="subtitle">This request has been blocked by the site&#39;s security system.</p>'
        '<div class="meta">'
        f'<div class="row"><span class="label">Ray ID</span><span class="value">{rid}</span></div>'
        f'<div class="row"><span class="label">Your IP</span><span class="value">{safe_ip}</span></div>'
        f'<div class="row"><span class="label">Reason</span><span class="value">{safe_reason}</span></div>'
        f'<div class="row"><span class="label">Time</span><span class="value">{t}</span></div>'
        '</div>'
        '<p class="footer">Protected by <a href="https://relintio.com" target="_blank" rel="noopener">Relintio</a></p>'
        '</div></body></html>'
    )
