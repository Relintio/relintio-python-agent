from __future__ import annotations

import asyncio
import random
import base64
import hashlib
import hmac as _hmac
import json
import os
import random
import re
import socket
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional

import httpx
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .passport import signing_headers
from .utils import build_cidr_index, cidr_index_match, normalize_ip


def signed_json_request(payload: Mapping[str, Any], license_key: str) -> tuple[str, Dict[str, str]]:
    """Serialise a body once and return it alongside the headers that sign it.

    Returning both from a single call is the whole point: the server hashes the
    bytes it receives, so anything that re-encodes the payload between signing
    and sending invalidates the signature. In particular the result must be
    passed to httpx as ``content=``; handing the original mapping to ``json=``
    lets httpx serialise it a second time, and its separator and ``ensure_ascii``
    choices differ from ours, so a body carrying a non-ASCII user agent would be
    transmitted in a form the signature does not cover.
    """
    body = json.dumps(payload, separators=(",", ":"))
    headers = {"Content-Type": "application/json"}
    headers.update(signing_headers(body, license_key))

    return body, headers


#: Fraction of allowed requests reported to the platform.
#:
#: Must match the platform's allow-sample rate and the rate the compiled engine
#: uses. All three feed one meter: the platform multiplies a reported ALLOW back
#: up by this rate to estimate real traffic, and that correction is only valid
#: if every agent samples at the same rate.
#:
#: It is deliberately not configurable. The ``allow_sample_rate`` keyword and
#: the ``UP_ALLOW_SAMPLE_RATE`` environment variable are deprecated and no
#: longer have an effect: an install setting either reports a number the
#: platform then multiplies by the wrong constant. Blocks, challenges, decoys
#: and slows are never sampled: they are the security record and the platform
#: counts them at face value.
ALLOW_SAMPLE_RATE = 0.01

#: What counts as a static asset when deciding whether a decision is reported.
#:
#: Every runtime carries this same list and the SDK metering contract test holds
#: them to it, because the answer to "what does one page view cost" must not
#: depend on which install path the customer picked. It did: the runtimes
#: disagreed about clean subresources, so the same site on the same plan burned
#: its allowance at wildly different rates for no reason a customer could see.
#:
#: This is deliberately its own list rather than a reuse of
#: :func:`ultimateprotector_agent.utils.is_static_request`, which decides
#: enforcement questions such as whether an rDNS lookup is worth the latency.
#: That one carries archive formats this contract does not, and editing either
#: to match the other would change what the agent enforces.
STATIC_ASSET_EXTENSIONS = (
    "css",
    "js",
    "mjs",
    "cjs",
    "map",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "ico",
    "bmp",
    "webp",
    "avif",
    "woff",
    "woff2",
    "ttf",
    "otf",
    "eot",
    "mp4",
    "webm",
    "ogg",
    "mp3",
    "wav",
    "pdf",
)

#: Built once at import, because the match below sits on the path of every
#: decision this agent makes and the answer never changes.
_STATIC_ASSET_SUFFIXES = tuple(f".{extension}" for extension in STATIC_ASSET_EXTENSIONS)


def is_static_asset_path(path: str) -> bool:
    """Whether a request path is a static asset.

    A case-insensitive suffix match against the path with the query string
    stripped, so ``/app.css?v=3`` is an asset. Only the end of the path counts,
    which is what keeps ``/logo.png/../admin`` out: it does not end in an
    extension, and a path that reaches the application behind this agent is a
    decision worth reporting however it is dressed up.
    """
    clean = (path or "").split("?", 1)[0].lower()

    return clean.endswith(_STATIC_ASSET_SUFFIXES)


INTEL_KEYS = [
    "banned_isps",
    "banned_asns",
    "scanner_uas",
    "proxy_domains",
    "cloudflare_cidrs",
    "bot_ua_regex",
    "banned_referrers",
    "bad_tls_fingerprints",
    "scanner_keywords",
    "honeypot_headers",
    "blocked_cidrs",
    # The published crawler and provider ranges travel under the same gate as
    # every other shared feed here, so a sync that changes nothing answers null
    # and the sets already held stay in force.
    "crawler_ranges",
    "provider_ranges",
    # Addresses the platform's own resolver has refuted a crawler claim for.
    # Same grammar and same gate, so this reader grows nothing new.
    "crawler_spoofers",
]

#: The published range contract this agent implements.
#:
#: The two sets travel with the ruleset and answer the two questions that used
#: to cost a reverse DNS lookup on the request path: whether a client is really
#: the crawler it claims to be, and whether a visitor is arriving from a VPN, a
#: proxy or a datacentre. A policy written to a contract this agent does not
#: implement is ignored, which leaves both layers exactly where they were. See
#: ``contracts/policy-ranges-v1.json``.
RANGES_CONTRACT = 1

#: The three published sets, in the order the crawler question reads them.
_PUBLISHED_RANGE_KEYS = ("crawler_ranges", "provider_ranges", "crawler_spoofers")


class UltimateProtectorClient:
    agent_kind = "python"
    agent_version = "0.12.0"
    protocol_version = 1
    capabilities = ["enforce:block", "enforce:challenge", "telemetry:v1", "obsidian"]

    max_ua_length = 1024

    def __init__(
        self,
        *,
        license_key: str,
        api_url: str,
        sync_interval_seconds: int,
    ) -> None:
        self.license_key = str(license_key)
        self.api_url = str(api_url).rstrip("/")
        self.sync_interval_seconds = max(10, int(sync_interval_seconds))
        # Fixed, not a parameter: see ALLOW_SAMPLE_RATE.
        self.allow_sample_rate = ALLOW_SAMPLE_RATE

        self.status = "empty"  # empty|success|expired
        self.synced_at = 0
        self.rules: Optional[Dict[str, Any]] = None
        self._next_sync_at = 0
        self._sync_failures = 0

        safe = hashlib.sha256(self.license_key.encode("utf-8")).hexdigest()[:16]
        self.cache_path = os.path.join(temp_dir(), f"up_rules_{safe}.json")

        self._refresh_task: Optional[asyncio.Task] = None
        self._refresh_lock = asyncio.Lock()
        self._background_tasks: set[asyncio.Task] = set()

        self._blocked_ip_set = None
        self._blocked_ip_set_version = None

        # Blocked ranges, prepared once per ruleset rather than walked per
        # request. Keyed on the list object the ruleset arrived with, which is
        # true whatever the platform does with version fields: a list this
        # process has already indexed is the same object it indexed.
        self._cidr_index = None
        self._cidr_index_source = None

        # The published crawler and provider ranges, indexed on the same terms
        # as the blocked ranges above. They are what takes a blocking reverse
        # DNS lookup off the request path for a crawler and for the shield.
        self._published_range_index: Dict[str, Any] = {k: None for k in _PUBLISHED_RANGE_KEYS}
        self._published_range_source: Dict[str, Any] = {k: None for k in _PUBLISHED_RANGE_KEYS}

        # Server-side cache invalidation version
        self._rules_version = 0

        # RDNS cache
        self.rdns_ttl_seconds = 86400
        self.rdns_max_entries = 5000
        self._rdns_cache: Dict[str, Dict[str, Any]] = {}

    def expired_html(self) -> str:
        return (
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\" />"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />"
            "<title>Service Notice</title>"
            "<style>body{background:#050507;color:#fff;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}.card{background:#0E0E10;padding:40px;border-radius:20px;border:1px solid rgba(255,255,255,.1);text-align:center}h1{color:#ef4444}</style>"
            "</head><body><div class=\"card\"><h1>Subscription Expired</h1><p>Security license inactive. Protection disabled.</p>"
            "<script>setTimeout(()=>location.reload(),6000)</script></div></body></html>"
        )

    def verify_up_token(self, token: str) -> bool:
        try:
            decoded = base64.b64decode(token.encode("utf-8"), validate=True).decode("utf-8")
            if "::" not in decoded:
                return False
            ts_raw, sig = decoded.split("::", 1)
            ts = int(ts_raw)
            if abs(time.time() - ts) > 120:
                return False
            raw = f"{ts}|{self.license_key}".encode("utf-8")
            calc = hmac_sha256(self.license_key.encode("utf-8"), raw)
            return safe_equals(calc, sig.encode("utf-8"))
        except Exception:
            return False

    async def get_rules(self, *, domain: str) -> Optional[Dict[str, Any]]:
        if self.status == "empty":
            self._load_from_disk()

        now = int(time.time())
        stale = now >= self._next_sync_at

        if self.rules is None and self.status != "expired":
            await self.refresh_rules(domain=domain)
            return self.rules

        if stale and self.status != "expired":
            self._schedule_refresh(domain=domain)

        return self.rules

    def _schedule_refresh(self, *, domain: str) -> None:
        if self._refresh_task and not self._refresh_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._refresh_task = loop.create_task(self.refresh_rules(domain=domain))
        self._track_task(self._refresh_task)

    async def refresh_rules(self, *, domain: str) -> None:
        async with self._refresh_lock:
            blocked_ver = int(self.rules.get("blocked_ips_version") or 0) if isinstance(self.rules, dict) else 0
            intel_ver = int(self.rules.get("intel_version") or 0) if isinstance(self.rules, dict) else 0

            payload = {
                "license_key": self.license_key,
                "domain": domain or "unknown",
                "blocked_ips_version": blocked_ver,
                "intel_version": intel_ver,
                "protocol_version": self.protocol_version,
                "agent_kind": self.agent_kind,
                "agent_version": self.agent_version,
                "capabilities": self.capabilities,
            }

            try:
                body, headers = signed_json_request(payload, self.license_key)
                headers["X-Agent-Version"] = self.agent_version
                async with httpx.AsyncClient(timeout=5.0) as client:
                    r = await client.post(self.api_url + "/agent/verify", content=body, headers=headers)
                    data = r.json()
            except Exception:
                self._schedule_next_sync(failed=True)
                return  # fail-open

            now = int(time.time())

            # The two licence states that stand the agent down, and the full
            # list of them. ``quota_exceeded`` used to be a third: an account
            # 20% over its allowance had its ruleset dropped and written away as
            # empty, so the site stopped being protected — and stayed that way
            # across a restart, because the empty state was on disk. Overage is
            # a billing event; the platform no longer emits this status, and an
            # old deployment that still does now falls through to the tail of
            # this method, which keeps the last good policy.
            #
            # Nothing may be added here without the same question being asked of
            # it. An unrecognised status is a control plane this agent does not
            # understand, and the answer to that is never to stop protecting.
            if isinstance(data, dict) and data.get("status") in ("expired", "outdated"):
                self.status = "expired"
                self.rules = None
                self.synced_at = now
                self._save_to_disk()
                self._schedule_next_sync(failed=False)
                return

            if isinstance(data, dict) and data.get("status") == "success":
                if data.get("encrypted") is True and data.get("payload"):
                    decoded = self._decrypt_rules_payload(str(data["payload"]))
                    if isinstance(decoded, dict):
                        merged = dict(decoded)

                        # Detect remote cache purge: if server's rules_version changed,
                        # discard stale intel instead of merging.
                        server_rv = int(data.get("rules_version") or merged.get("rules_version") or 0)
                        if server_rv > self._rules_version and self._rules_version > 0:
                            # Purge signal — accept payload as-is, drop old intel.
                            self._blocked_ip_set = None
                            self._blocked_ip_set_version = None
                            self._cidr_index = None
                            self._cidr_index_source = None
                            self._published_range_index = {k: None for k in _PUBLISHED_RANGE_KEYS}
                            self._published_range_source = {k: None for k in _PUBLISHED_RANGE_KEYS}
                        elif isinstance(self.rules, dict):
                            for k in INTEL_KEYS:
                                if k in merged and merged.get(k) is None:
                                    merged[k] = self.rules.get(k)
                            if "global_blocked_ips" in merged and merged.get("global_blocked_ips") is None:
                                merged["global_blocked_ips"] = self.rules.get("global_blocked_ips")

                        self._rules_version = server_rv
                        self.status = "success"
                        self.rules = merged
                        self.synced_at = now
                        self._save_to_disk()
                        self._schedule_next_sync(failed=False)
                        return

                # success but empty payload (domain blocked/revoked)
                if data.get("encrypted") is False and (data.get("payload") is None):
                    self.status = "success"
                    self.rules = None
                    self.synced_at = now
                    self._save_to_disk()
                    self._schedule_next_sync(failed=False)
                    return

            # Everything else — an unknown status, an empty body, a success
            # whose payload would not decrypt — is treated as a failed sync:
            # back off and try again. ``self.rules`` is untouched and nothing is
            # written to disk, so the agent keeps enforcing the last policy it
            # successfully decoded. A response this agent cannot read is not
            # permission to stop protecting.
            self._schedule_next_sync(failed=True)

    def _schedule_next_sync(self, *, failed: bool) -> None:
        self._sync_failures = min(self._sync_failures + 1, 5) if failed else 0
        base = min(300, self.sync_interval_seconds * (2 ** self._sync_failures)) if failed else self.sync_interval_seconds
        delay = max(8, round(base * random.uniform(0.8, 1.2)))
        self._next_sync_at = int(time.time()) + delay

    def _decrypt_rules_payload(self, b64: str) -> Optional[Dict[str, Any]]:
        try:

            raw = base64.b64decode(b64)
            # Wire format: IV[16] + ciphertext[N] + HMAC-SHA256[32]
            if len(raw) < 49:  # 16 IV + 1 min cipher + 32 HMAC
                return None
            mac = raw[-32:]
            body = raw[:-32]
            iv = body[:16]
            ciphertext = body[16:]

            enc_key = hashlib.sha256(self.license_key.encode("utf-8")).digest()
            mac_key = hashlib.sha256((self.license_key + ":hmac").encode("utf-8")).digest()

            expected_mac = _hmac.new(mac_key, body, digestmod=hashlib.sha256).digest()
            if not _hmac.compare_digest(expected_mac, mac):
                return None

            cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
            decryptor = cipher.decryptor()
            padded = decryptor.update(ciphertext) + decryptor.finalize()
            plain = pkcs7_unpad(padded)
            data = json.loads(plain.decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    @property
    def _cache_mac_path(self) -> str:
        return self.cache_path + ".mac"

    def _load_from_disk(self) -> None:
        try:
            with open(self.cache_path, "r", encoding="utf-8") as f:
                raw = f.read()
            # Verify HMAC integrity — prevents cache poisoning on shared hosting
            try:
                with open(self._cache_mac_path, "r", encoding="utf-8") as mf:
                    stored_mac = mf.read().strip()
                expected_mac = _hmac.new(
                    self.license_key.encode("utf-8"), raw.encode("utf-8"), digestmod=hashlib.sha256
                ).hexdigest()
                if not stored_mac or not _hmac.compare_digest(expected_mac, stored_mac):
                    # HMAC mismatch — cache was tampered with, delete and re-fetch
                    try:
                        os.unlink(self.cache_path)
                    except OSError:
                        pass
                    try:
                        os.unlink(self._cache_mac_path)
                    except OSError:
                        pass
                    return
            except FileNotFoundError:
                # No MAC file — legacy cache or first run; delete and re-fetch
                try:
                    os.unlink(self.cache_path)
                except OSError:
                    pass
                return
            data = json.loads(raw)
            if not isinstance(data, dict):
                return
            if data.get("status") == "expired":
                self.status = "expired"
                self.synced_at = int(data.get("synced_at") or 0)
                self.rules = None
                return
            if isinstance(data.get("rules"), dict):
                self.status = "success"
                self.synced_at = int(data.get("synced_at") or 0)
                self.rules = data.get("rules")
        except Exception:
            return

    def _save_to_disk(self) -> None:
        try:
            payload = {"synced_at": int(self.synced_at), "status": self.status}
            if self.status == "success":
                payload["rules"] = self.rules
            json_str = json.dumps(payload)
            tmp = self.cache_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(json_str)
            os.replace(tmp, self.cache_path)
            # Write HMAC sidecar for integrity verification on next read
            mac = _hmac.new(
                self.license_key.encode("utf-8"), json_str.encode("utf-8"), digestmod=hashlib.sha256
            ).hexdigest()
            mac_tmp = self._cache_mac_path + ".tmp"
            with open(mac_tmp, "w", encoding="utf-8") as f:
                f.write(mac)
            os.replace(mac_tmp, self._cache_mac_path)
        except Exception:
            return

    def is_globally_blocked_ip(self, rules: Mapping[str, Any], ip: str) -> bool:
        ver = rules.get("blocked_ips_version")
        if ver is None:
            return False
        if self._blocked_ip_set is None or self._blocked_ip_set_version != ver:
            ips = rules.get("global_blocked_ips")
            self._blocked_ip_set = set(ips) if isinstance(ips, list) else set()
            self._blocked_ip_set_version = ver
        return ip in self._blocked_ip_set

    def in_blocked_cidr(self, rules: Mapping[str, Any], ip: str) -> bool:
        source = rules.get("blocked_cidrs")
        if self._cidr_index_source is not source:
            self._cidr_index_source = source
            self._cidr_index = build_cidr_index(source) if source else None
        return cidr_index_match(self._cidr_index, ip)

    # ------------------------------------------------------------------
    #  The published address range sets.
    #
    #  Two questions used to need a resolver on the request path: is this
    #  visitor really the crawler it says it is, and is it arriving from a VPN,
    #  a proxy or a datacentre. Neither needs DNS. Verified crawlers publish the
    #  addresses they crawl from and infrastructure providers publish the
    #  prefixes they announce, both are range membership, and this client
    #  already answers range membership in constant time for the shared
    #  blocklist. See ``contracts/policy-ranges-v1.json``.
    #
    #  Named the way the rest of the fleet names them rather than left private,
    #  because these three predicates are the shared vocabulary every other
    #  runtime exposes, and the cross-runtime parity suite drives them by name.
    #  Having them unnamed here is part of what let this runtime drift.
    # ------------------------------------------------------------------

    def ranges_usable(self, rules: Mapping[str, Any]) -> bool:
        """Whether a HIT against the published sets is still worth trusting.

        The long horizon, because a hit says an address is inside a prefix an
        operator publishes and operators withdraw prefixes a handful of times a
        year. It is bounded rather than unbounded because an address an operator
        has given up would otherwise go on authenticating whoever gets it next.

        A timestamp in the future is age zero rather than suspect: a clock
        behind the platform's is not a stale set, and refusing to trust one on
        that basis would switch two layers off for a reason that has nothing to
        do with the data.

        ``ranges_miss_max_age`` travels beside ``ranges_max_age`` and is not read
        here. It bounds how long an ABSENCE is worth reporting to a platform
        that can check it with a resolver, and the contract has the runtimes
        that own a resolver report nothing at all. This one does, so the miss
        horizon gates nothing on this wire.
        """
        try:
            contract = int(rules.get("ranges_contract") or RANGES_CONTRACT)
            fetched_at = int(rules.get("ranges_fetched_at") or 0)
            max_age = int(rules.get("ranges_max_age") or 0)
        except (TypeError, ValueError):
            return False

        if contract != RANGES_CONTRACT or fetched_at <= 0 or max_age <= 0:
            return False

        return max(0, int(time.time()) - fetched_at) <= max_age

    def _in_published_range(self, rules: Mapping[str, Any], which: str, ip: str) -> bool:
        """Whether an address is inside one of the published sets.

        A HIT IS EVIDENCE AND A MISS IS SILENCE, which is why every caller reads
        this as a positive only. An address in none of the published ranges is
        not thereby proved to be nobody: the copy in hand can be a day behind
        the publisher, and a range added last week would otherwise turn a real
        crawler into a refusal the customer cannot see.

        Indexed once per ruleset, keyed on the list object the ruleset arrived
        with for the same reason the blocked ranges are.
        """
        if not self.ranges_usable(rules):
            return False

        source = rules.get(which)
        if not isinstance(source, list):
            source = None

        if self._published_range_source.get(which) is not source:
            self._published_range_source[which] = source
            self._published_range_index[which] = build_cidr_index(source) if source else None

        return cidr_index_match(self._published_range_index.get(which), ip)

    def published_crawler(self, rules: Mapping[str, Any], ip: str) -> bool:
        """Whether an address is inside a published crawler range."""
        return self._in_published_range(rules, "crawler_ranges", ip)

    def published_provider(self, rules: Mapping[str, Any], ip: str) -> bool:
        """Whether an address is inside a published hosting, proxy or VPN range."""
        return self._in_published_range(rules, "provider_ranges", ip)

    def confirmed_spoofer(self, rules: Mapping[str, Any], ip: str) -> bool:
        """Whether the platform's own resolver refuted this address's claim.

        Still reverse DNS, and still forward-confirmed; the only difference is
        who performed it and when. This client has a resolver of its own and its
        own completed answer wins over this one, which is what
        :meth:`is_safe_seo_crawler` reads first.
        """
        return self._in_published_range(rules, "crawler_spoofers", ip)

    async def log_allow_verified_human(self, *, ip: str, ua: str, method: str, host: str, path: str, country: str) -> None:
        await self.log_allow("Verified Human", None, {
            "ip": ip,
            "ua": ua,
            "method": method,
            "host": host,
            "path": path,
            "country": country,
        })

    async def log_allow(self, reason: str, reason_code: Optional[str], ctx: Mapping[str, Any]) -> None:
        await self._log("ALLOW", reason, reason_code, ctx)

    async def log_block(self, reason: str, reason_code: Optional[str], ctx: Mapping[str, Any]) -> None:
        await self._log("BLOCK", reason, reason_code, ctx)

    async def log_challenge(self, reason: str, reason_code: Optional[str], ctx: Mapping[str, Any]) -> None:
        await self._log("CHALLENGE", reason, reason_code, ctx)

    async def _log(self, action: str, reason: str, reason_code: Optional[str], ctx: Mapping[str, Any]) -> None:
        """Report one decision.

        ALLOW is sampled at :data:`ALLOW_SAMPLE_RATE`; BLOCK, CHALLENGE, DECOY
        and SLOW are reported in full — they are the security record, and the
        platform counts them at face value.

        There is no ``force`` escape hatch any more. It existed so a block could
        skip the sampling gate, which the gate never applied to; what it also
        did was let an ALLOW past it, and one caller doing that puts a hundredfold
        error into the customer's meter.
        """
        ip = normalize_ip(ctx.get("ip"))
        if not ip:
            return

        # An asset that came back clean is not a security event, and it is the
        # largest single item on the bill if it is counted as one. A page view
        # is one document and thirty to sixty subresources, so reporting the
        # clean ones makes the same site cost around forty times as much, and
        # not one of those forty is a decision a customer would pay to have
        # made. An asset that was blocked, challenged, decoyed or slowed still
        # reports in full: that one is a decision, and it is the evidence a rule
        # fired.
        if action == "ALLOW" and is_static_asset_path(str(ctx.get("path") or "")):
            return

        if action == "ALLOW" and random.random() > ALLOW_SAMPLE_RATE:
            return

        body: Dict[str, Any] = {
            "license_key": self.license_key,
            "ip": ip,
            "action": action,
            "reason": reason,
            "reason_code": reason_code,
            "user_agent": ctx.get("ua") or "",
            "ua_hash": hashlib.sha256((ctx.get("ua") or "").encode("utf-8")).hexdigest() if ctx.get("ua") else None,
            "country": ctx.get("country") or "XX",
            "method": ctx.get("method") or "",
            "host": ctx.get("host") or "",
            "path": ctx.get("path") or "/",
            "protocol_version": self.protocol_version,
            "agent_kind": self.agent_kind,
            "agent_version": self.agent_version,
            "capabilities": self.capabilities,
        }

        # Fire-and-forget
        try:
            self._track_task(asyncio.create_task(self._post_log(body)))
        except RuntimeError:
            # no running loop
            return

    async def _post_log(self, body: Dict[str, Any]) -> None:
        try:
            # This call is fire-and-forget and the response is never inspected,
            # so an unsigned request would be rejected by the ingest endpoint
            # without anything here noticing telemetry had stopped arriving.
            content, headers = signed_json_request(body, self.license_key)
            async with httpx.AsyncClient(timeout=2.0) as client:
                await client.post(self.api_url + "/agent/log", content=content, headers=headers)
        except Exception:
            return

    async def rdns_lookup(self, ip: str) -> Optional[str]:
        ip = normalize_ip(ip)
        if not ip:
            return None

        now = int(time.time())
        hit = self._rdns_cache.get(ip)
        if isinstance(hit, dict) and (now - int(hit.get("t") or 0)) < self.rdns_ttl_seconds:
            return hit.get("h")

        try:
            hostname = await asyncio.wait_for(asyncio.to_thread(self._dns_reverse, ip), timeout=3.0)
        except (asyncio.TimeoutError, OSError):
            hostname = None
        self._rdns_cache[ip] = {**(hit or {}), "t": now, "h": hostname}

        if len(self._rdns_cache) > self.rdns_max_entries:
            items = sorted(self._rdns_cache.items(), key=lambda kv: int((kv[1] or {}).get("t") or 0))
            drop = max(1, int(self.rdns_max_entries * 0.1))
            for k, _ in items[:drop]:
                self._rdns_cache.pop(k, None)

        return hostname

    def _cached_verification(self, ip: str, key: str) -> Optional[bool]:
        """A forward-confirmed reverse DNS answer this client already reached.

        Split out of the two verifiers below so that the crawler question can
        read it before it reads anything published. It is the same cache and the
        same lifetime; only the moment it is consulted moved.
        """
        entry = self._rdns_cache.get(normalize_ip(ip) or "")
        if not isinstance(entry, dict) or key not in entry:
            return None

        if (int(time.time()) - int(entry.get("t") or 0)) >= self.rdns_ttl_seconds:
            return None

        return bool(entry.get(key))

    async def is_safe_seo_crawler(self, *, ua: str, ip: str, rules: Optional[Mapping[str, Any]] = None) -> bool:
        """Whether this visitor is the crawler its user agent claims to be.

        THE ORDER IS THE POINT. A completed forward-confirmed reverse DNS answer
        wins wherever this client already holds one, because it is live,
        per-address and cannot be produced without control of the operator's own
        DNS, while a published list is a snapshot that can be a day old. That is
        also what keeps this change from moving a verdict: every answer this
        client reached by resolving is still the answer it gives.

        Where it holds none, the published sets answer, and answering from them
        is what takes the lookup off the request path rather than merely
        shortening it: an address inside a published range must not cost a DNS
        round trip at all, and the common case is exactly that address. The
        resolver is still there behind them and still decides for everything the
        published sets do not cover.

        The sets are consulted only for a client wearing a crawler's name. A
        published range is evidence about a claim rather than a general
        allowlist, and reading it as one would turn an operator's shared range
        into a way past every layer below for anything else inside it.
        """
        ua_l = (ua or "").lower()

        google = any(t in ua_l for t in [
            "googlebot",
            "adsbot-google",
            "mediapartners-google",
            "google-inspectiontool",
            "googleother",
            "google-extended",
            "apis-google",
        ])

        other = not google and any(t in ua_l for t in [
            "bingbot", "msnbot",
            "yandex",
            "baiduspider",
            "duckduckbot",
            "applebot",
            "sogou",
            "exabot",
            "seznambot",
            "naverbot",
            "petalbot",
            "bytespider",
            "slurp",
        ])

        if not google and not other:
            return False

        settled = self._cached_verification(ip, "gv" if google else "sv")
        if settled is not None:
            return settled

        if rules is not None:
            normalised = normalize_ip(ip)

            # The operator's own publication is read before the refutation list,
            # so an address in both is the operator's. A spoofer hit is not a
            # second kind of evidence: it is this same forward-confirmed lookup,
            # performed by the half of the arrangement that had no request
            # waiting on it.
            if normalised and self.published_crawler(rules, normalised):
                return True

            if normalised and self.confirmed_spoofer(rules, normalised):
                return False

        return await (self._is_verified_google_ip(ip) if google else self._is_verified_seo_ip(ip))

    async def _is_verified_google_ip(self, ip: str) -> bool:
        ip = normalize_ip(ip)
        if not ip:
            return False

        now = int(time.time())
        hit = self._rdns_cache.get(ip)
        if isinstance(hit, dict) and "gv" in hit and (now - int(hit.get("t") or 0)) < self.rdns_ttl_seconds:
            return bool(hit.get("gv"))

        host = await self.rdns_lookup(ip)
        h = (host or "").lower().rstrip(".")
        verified = False
        if h and (h.endswith(".googlebot.com") or h.endswith(".google.com")):
            try:
                ips = await asyncio.wait_for(asyncio.to_thread(self._dns_forward_ips, h), timeout=3.0)
            except (asyncio.TimeoutError, OSError):
                ips = []
            verified = ip in ips

        self._rdns_cache[ip] = {**(hit or {}), "t": now, "h": host, "gv": verified}
        return verified

    async def _is_verified_seo_ip(self, ip: str) -> bool:
        ip = normalize_ip(ip)
        if not ip:
            return False

        suffixes = [
            ".search.msn.com",
            ".yandex.ru", ".yandex.net", ".yandex.com",
            ".baidu.com",
            ".duckduckgo.com",
            ".applebot.apple.com",
            ".sogou.com",
            ".exabot.com",
            ".seznam.cz",
            ".naver.com",
            ".petalbot.com",
            ".bytespider.com",
            ".crawl.yahoo.net", ".yahoo.com",
        ]

        now = int(time.time())
        hit = self._rdns_cache.get(ip)
        if isinstance(hit, dict) and "sv" in hit and (now - int(hit.get("t") or 0)) < self.rdns_ttl_seconds:
            return bool(hit.get("sv"))

        host = await self.rdns_lookup(ip)
        h = (host or "").lower().rstrip(".")
        verified = False
        if h:
            for s in suffixes:
                if h.endswith(s):
                    try:
                        ips = await asyncio.wait_for(asyncio.to_thread(self._dns_forward_ips, h), timeout=3.0)
                    except (asyncio.TimeoutError, OSError):
                        ips = []
                    verified = ip in ips
                    break

        self._rdns_cache[ip] = {**(hit or {}), "t": now, "h": host, "sv": verified}
        return verified

    @staticmethod
    def _dns_reverse(ip: str) -> Optional[str]:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return host if host and host != ip else None
        except Exception:
            return None

    @staticmethod
    def _dns_forward_ips(hostname: str) -> List[str]:
        host = (hostname or "").strip().lower().rstrip(".")
        if not host:
            return []
        ips: List[str] = []
        try:
            infos = socket.getaddrinfo(host, None)
            for fam, _, _, _, sockaddr in infos:
                if fam in (socket.AF_INET, socket.AF_INET6):
                    ip = normalize_ip(sockaddr[0])
                    if ip:
                        ips.append(ip)
        except Exception:
            return []
        # unique
        return sorted(set(ips))

    def _track_task(self, task: asyncio.Task) -> None:
        self._background_tasks.add(task)

        def complete(done: asyncio.Task) -> None:
            self._background_tasks.discard(done)
            if done.cancelled():
                return
            try:
                done.exception()
            except (asyncio.CancelledError, Exception):
                return

        task.add_done_callback(complete)


class GeoLookupCache:
    """Async in-memory geo lookup cache with TTL (mirrors Node GeoLookupCache)."""

    def __init__(self, *, api_url: str, license_key: str, ttl_seconds: int = 86400, max_entries: int = 10000) -> None:
        self.api_url = str(api_url or "").rstrip("/")
        self.license_key = str(license_key or "")
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._cache: Dict[str, Dict[str, Any]] = {}  # ip -> {country, ts}
        self._pending: Dict[str, asyncio.Future] = {}  # deduplication
        self._lock = asyncio.Lock()

    async def lookup(self, ip: str) -> str:
        ip = normalize_ip(ip)
        if not ip:
            return "XX"

        now = int(time.time())
        hit = self._cache.get(ip)
        if hit and (now - int(hit.get("ts") or 0)) < self.ttl_seconds:
            return str(hit.get("country") or "XX")

        # Deduplicate concurrent lookups
        async with self._lock:
            pending = self._pending.get(ip)
            if pending is None:
                pending = asyncio.get_running_loop().create_future()
                self._pending[ip] = pending
                owns_lookup = True
            else:
                owns_lookup = False

        if not owns_lookup:
            return await asyncio.shield(pending)

        try:
            country = await self._fetch(ip)
            self._cache[ip] = {"country": country, "ts": now}
            self._evict()
            if not pending.done():
                pending.set_result(country)
            return country
        except Exception:
            if not pending.done():
                pending.set_result("XX")
            return "XX"
        finally:
            async with self._lock:
                if self._pending.get(ip) is pending:
                    self._pending.pop(ip, None)

    async def _fetch(self, ip: str) -> str:
        try:
            content, headers = signed_json_request(
                {"license_key": self.license_key, "ip": ip}, self.license_key
            )
            async with httpx.AsyncClient(timeout=3.0) as client:
                r = await client.post(
                    self.api_url + "/agent/geo-lookup",
                    content=content,
                    headers=headers,
                )
                data = r.json()
                if isinstance(data, dict) and isinstance(data.get("country"), str) and len(data["country"]) == 2:
                    return data["country"].upper()
        except Exception:
            pass
        return "XX"

    def _evict(self) -> None:
        if len(self._cache) <= self.max_entries:
            return
        items = sorted(self._cache.items(), key=lambda kv: int(kv[1].get("ts") or 0))
        drop = max(1, int(self.max_entries * 0.1))
        for k, _ in items[:drop]:
            self._cache.pop(k, None)


def temp_dir() -> str:
    return os.getenv("TMPDIR") or os.getenv("TEMP") or os.getenv("TMP") or "/tmp"


def pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        raise ValueError("empty")
    pad = data[-1]
    if pad < 1 or pad > 16:
        raise ValueError("bad padding")
    if data[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad padding")
    return data[:-pad]


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return _hmac.new(key, msg, digestmod=hashlib.sha256).hexdigest().encode("utf-8")


def safe_equals(a: bytes, b: bytes) -> bool:
    try:
        return _hmac.compare_digest(a, b)
    except Exception:
        return False
