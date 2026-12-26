<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/relintio-logo-dark.svg">
    <img src="./assets/relintio-logo-light.svg" alt="Relintio" width="260">
  </picture>

  <h1>relintio-agent</h1>

  <p>
    <a href="https://pypi.org/project/relintio-agent/"><img alt="pypi" src="https://img.shields.io/pypi/v/relintio-agent?color=efd420"></a>
    <a href="https://www.python.org/downloads/"><img alt="python" src="https://img.shields.io/pypi/pyversions/relintio-agent?color=efd420"></a>
    <a href="./LICENSE"><img alt="license" src="https://img.shields.io/badge/license-proprietary-efd420"></a>
  </p>

  <p><strong>The Relintio in-process agent for Python ASGI applications.</strong></p>
</div>

---

ASGI middleware that scores every request inside your own process, against a policy it synchronizes from the control plane and caches on disk, and enforces the decision before any of your routes run. No proxy, no DNS change, and no round trip on the hot path: a visitor who has already passed the challenge is recognised from a signed cookie the agent verifies locally.

```py
from fastapi import FastAPI
from relintio_agent.asgi import UltimateProtectorMiddleware

app = FastAPI()

app.add_middleware(
    UltimateProtectorMiddleware,
    license_key="UP_LIVE_...",
    api_url="https://api.relintio.com/v1",
)
```

## Installation

```bash
pip install relintio-agent
```

Python 3.10 or newer. Depends on `httpx` and `cryptography`.

This is a **server-side** SDK. It holds your licence key, which never leaves the server: it is the HMAC key that signs every outbound call and mints every passport, and the browser SDKs deliberately carry a publishable key instead. If a licence key would end up in a bundle, in a template, or in a URL, that is the bug — not a configuration to work around.

## Quickstart

### FastAPI, Starlette, or any ASGI app

`add_middleware` wraps the whole application, so it covers every route regardless of where this call sits relative to your route definitions. It does have to run before the app starts serving requests.

```py
import os

from fastapi import FastAPI
from relintio_agent.asgi import UltimateProtectorMiddleware

app = FastAPI()

app.add_middleware(
    UltimateProtectorMiddleware,
    license_key=os.environ["UP_LICENSE_KEY"],
    api_url=os.environ["UP_API_URL"],
    except_paths=["/healthz", "/webhooks/*"],
)
```

Exclude health checks and inbound webhooks explicitly, as above. Machine callers score as bots, and the alternative — lowering protection globally to stop paging yourself — protects nobody.

### From the environment instead

If you can change how the app is created but would rather keep configuration out of code:

```py
from fastapi import FastAPI
from relintio_agent import wrap_asgi_app

app = wrap_asgi_app(FastAPI())
```

```dotenv
UP_LICENSE_KEY=UP_LIVE_...
UP_API_URL=https://api.relintio.com/v1
```

`wrap_asgi_app` returns the app untouched when `UP_LICENSE_KEY` or `UP_API_URL` is missing, and when `UP_AGENT_DISABLE` is set. That is deliberate — an app that will not boot because a key is absent is a worse outage than an app that boots unprotected — but it means a typo in an environment variable name looks exactly like a working install. Verify against the control plane before calling it done.

### Without touching the app factory

The Python bundle from **Dashboard → Deployment → Python** ships a `sitecustomize.py`. Put its directory on `PYTHONPATH`, set `UP_ASGI_APP="module:app"`, and it imports that object on interpreter startup, wraps it, and writes it back. Every failure path in it is a silent pass — it is a convenience, not a guarantee.

## Configuration

| Option | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `license_key` | `UP_LICENSE_KEY` | — | Required. |
| `api_url` | `UP_API_URL` | — | Required. `https://api.relintio.com/v1`. |
| `sync_interval_seconds` | `UP_SYNC_INTERVAL_SECONDS` | `10` | Policy refresh interval. Floored at 10. |
| `only_paths` | `UP_ONLY_PATHS` | — | Protect only these. Exact (`/checkout`) or prefix (`/product/*`). |
| `except_paths` | `UP_EXCEPT_PATHS` | — | Never protect these. Wins over `only_paths`. |
| `only_regex` | `UP_ONLY_REGEX` | — | Protect only paths matching this Python regex. |
| — | `UP_AGENT_DISABLE` | — | `wrap_asgi_app` returns the app unwrapped. |

Environment lists are comma- or newline-separated, and the `UP_` prefix is configurable via `config_from_env(prefix=...)`.

**Clean traffic is sampled, and that is not configurable.** `ALLOW_SAMPLE_RATE` in `ultimateprotector_agent.client` must match the platform's allow-sample rate. The platform multiplies a reported allow back up by that rate to estimate real traffic, so an install choosing its own rate reports a number the platform then corrects by the wrong constant, on that customer's bill. The `allow_sample_rate` keyword and the `UP_ALLOW_SAMPLE_RATE` environment variable are deprecated for that reason. Blocks, challenges, decoys and slows are never sampled: they are the security record and are counted at face value.

Everything else — rules, blocklists, allowlists, geo policy, custom WAF rules — lives in the dashboard and arrives through the sync described below. Nothing about detection is configured here. The tier thresholds and the rate limiter's shape arrive with the policy, set by the licence's `sensitivity`; the scoring weights below are the agent's own and are not configurable from either side.

## What happens on a request

In order, and the order is the point:

1. **Scope filter.** Non-HTTP scopes and paths excluded by `only_paths` / `except_paths` / `only_regex` pass straight through.
2. **Challenge return.** A request carrying `?up_token=` is verified as a v2 pass token. Valid, and the agent mints its own passport cookie and redirects to the same URL with the token stripped. Invalid, and it is a `403` — the only way to hold a valid token is to have just passed the challenge, so a broken one is an attempt, not an accident.
3. **Passport.** A valid `relintio_passport` cookie short-circuits to allow, verified locally with no network call.
4. **Policy.** Rules are fetched from `/agent/verify`, AES-256-CBC encrypted under a key derived from the licence key and authenticated with HMAC before decryption. They are cached in memory, and on disk beside an HMAC sidecar — a cache whose MAC does not verify is deleted and re-fetched rather than trusted, because shared hosting means the file is not yours alone.
5. **Server-side exclusions.** `bypass_paths` and `curl_safety_paths` from the policy, then TLS fingerprint checks, the IP allowlist, and SEO safety.
6. **Intelligence.** Global blocklist, geo firewall, blocked CIDRs, honeypot headers, scanner user agents and bot regexes, the VPN and proxy shield, referrer checks, then your custom WAF rules.
7. **Deep scan.** The additive score below, and the tier it lands in.
8. **Allow**, reported at the sample rate.

**The two questions that used to need DNS are answered from published files first.** Whether a visitor is really the crawler its user agent claims to be, and whether it is arriving from a VPN, a proxy or a datacentre, are both range membership: verified crawlers publish the addresses they crawl from and infrastructure providers publish the prefixes they announce. The platform fetches those files daily and ships them with the policy, and this agent probes an index it built when the policy arrived. An address a published set covers never reaches a resolver at all, which is the point: this is a blocking DNS round trip removed from the request rather than shortened.

Reverse DNS is still there behind them and still decides. A forward-confirmed answer this agent has already reached wins over a published set, because it is live and per-address where a published list is a snapshot that can be a day old, and anything the sets do not cover is resolved exactly as before. A published set past its freshness horizon is not read at all and both layers fall back to what they always did. A hit is evidence and an absence is silence: nothing is ever refused because a set was missing, stale, or did not list an address.

Refresh happens in the background on a jittered interval — `sync_interval_seconds` multiplied by 0.8–1.2 — and backs off exponentially to five minutes after repeated failures, so a control plane recovering from an outage is not re-hammered by every agent at once.

## Risk scoring

Signals are independent and additive, and the total is capped:

| Signal | Why |
| --- | --- |
| Empty User-Agent | No browser omits it. |
| Implausibly short User-Agent | Too short to be a real one. |
| Scanner keyword in User-Agent | Matched against the keyword list from policy. |
| Rate burst | Token bucket exhausted. |
| No `Accept-Language` | Every browser sends one. |
| Missing or unspecific `Accept` | Generic client. |
| `POST` without `Referer` | Form submission from nowhere. |
| `Connection: close` | Not how browsers behave. |

| Tier | What happens |
| --- | --- |
| Allow | The request proceeds. |
| Slow | Two-second `asyncio.sleep`, then proceeds. |
| Challenge | Redirect to the hosted challenge. |
| Decoy | A maintenance page, served `200`. |
| Block | The configured block response. |

The rate limiter is a per-IP token bucket refilled continuously, with per-route multipliers that widen it for bulk static-asset paths and tighten it for authentication and admin routes. Buckets idle for two minutes are evicted every five.

Deep scan is skipped for paths the policy marks curl-safe, so an API a customer calls with `curl` is not blocked for looking like `curl`.

## Passport v2 and request signing

Both mechanisms are specified in the platform's agent protocol contract, and this SDK is checked against the shared passport conformance vectors. Neither needs the network at verification time, because the edge has to keep deciding when the control plane is unreachable.

A **passport** is `v2.<payload>.<signature>` — HMAC-SHA256 over the encoded payload bytes, keyed on the licence key. It expires on its own, and it is bound to the visitor's raw `User-Agent` and `Accept-Language` headers, so a stolen cookie is worth nothing on another client. The binding uses the uncapped header values: the agent truncates the user agent to 1024 characters for logging, and using that truncated value here would make this agent disagree with the challenge server and lock out every visitor with a long user agent. The IP is deliberately not part of the binding, because the challenge and the protected site routinely observe different client addresses. The cookie is `HttpOnly`, `SameSite=Lax`, `Secure` over HTTPS, with its lifetime clamped to between 5 minutes and 7 days.

**Signing** covers the exact transmitted bytes. Every outbound call — `/agent/verify`, `/agent/log`, `/agent/heartbeat`, `/agent/challenge/init`, `/agent/geo-lookup` — goes through `signed_json_request()`, which serialises the body once and returns it alongside the headers that sign it:

```py
from ultimateprotector_agent.client import signed_json_request

body, headers = signed_json_request({"license_key": "UP_LIVE_...", "ip": "203.0.113.7"}, "UP_LIVE_...")
# httpx: content=body, never json=payload
```

Returning both from one call is the whole design. The server hashes the bytes it receives, so anything that re-encodes the payload after signing produces a signature it cannot reproduce — and `httpx`'s separators and `ensure_ascii` differ from ours, so a body carrying a non-ASCII user agent would go out in a form the signature does not cover. Serialise once, hash those bytes, send those bytes. A new endpoint added around this helper rather than through it will not degrade gracefully; it will take a `401` and go quiet.

Signatures carry a timestamp the server checks against its own clock, so keep the server's clock in step with NTP.

## Challenge disabled

`challenge_enabled` is a policy setting and it is also plan-gated: a licence without the bot challenge has it forced off server-side.

Rather than have each agent read the flag, `/agent/challenge/init` refuses to issue a token when it is off and answers `200` with `{"status": "challenge_disabled", "fallback": "allow"|"block"}`. The `200` is deliberate — this is a policy answer, not an outage, and an agent that treated it as a failure would fail closed on a setting the customer turned off on purpose.

This agent does call that endpoint, and `_start_challenge()` reads `fallback` off the answer. `allow` is the only value that clears it, so a `fallback` that is missing or that this agent does not recognise blocks — the platform's own default, and the safe reading of a field it could not parse. `_respond_challenge()` returns `False` on `allow` and the request carries on down the middleware to your application; on `block` it serves the block page and returns `True`. Every caller branches on that return, so the two cannot diverge.

Do not confuse this with a failed call. `challenge_disabled` is a policy answer carrying what to do instead; a timeout, a refused connection or an unreadable body is `unavailable`, which has no fallback to honour and always blocks. `_start_challenge()` keeps the two apart, and so must anything built on top of it.

## Edge cases

**An unreachable control plane fails open.** A timed-out sync leaves the last known rules in place, or lets the request through when there are none, and schedules a retry.

**An answer of expired or outdated does not.** Both put the agent into its `expired` state, and in that state it stops evaluating and serves a `503` notice page that reloads every six seconds — for every visitor, until the licence is restored. That is protection ending loudly rather than silently, but it is a hard failure and worth knowing before you deploy.

Those two are the whole list. Going over an allowance warns and bills, and never withdraws protection. Anything else the control plane can answer with, whether an unknown status, an empty body or a payload that will not decrypt, is a failed sync: the last good policy stays in force and the agent retries with backoff.

**A challenge that cannot be initialised becomes a block.** `/agent/challenge/init` is signed like everything else; if it fails, the agent serves the block page rather than putting the licence key in a redirect URL where it would land in access logs and referrer headers. No challenge was issued, so nothing was passed, and the score that sent this visitor here still stands — the whole fleet agrees on this, and an unreachable token service is not the way in. See *Challenge disabled* above for the case where the customer turned the challenge off on purpose, which is not this one.

**Geo is resolved server-side when the CDN did not.** With no `CF-IPCountry` or equivalent, the agent calls `/agent/geo-lookup`, which reads local MaxMind GeoLite2 data. Results are cached for 24 hours, concurrent lookups for the same address are deduplicated, and a failed lookup yields `XX` rather than an error.

**Geo blocks are soft.** A visitor refused by the geo firewall gets a plain regional-policy page and no ban — they are not an attacker, they are in the wrong country.

**Logging is fire-and-forget.** Log calls are background tasks whose responses are never inspected, so nothing local notices if the ingest endpoint rejects them. A logging outage is invisible from inside the process; check the dashboard, not the application log.

**Heartbeat is a background thread**, at most one every five minutes, taken off the event loop with a two-second timeout, and swallowing all errors.

## Reported version

The agent sends its version as `agent_version` on every call and in the `X-Agent-Version` header, and that is what the dashboard displays. It is the same number `pyproject.toml` publishes to PyPI, so the version you installed and the version the dashboard shows are one number rather than two.

They were two once. The distribution moved and the reported value stayed where it was, which made the question "which version is that install running" unanswerable from either end: pip said one thing, the dashboard said another, and neither was wrong about what it could see. A test in the platform repository now holds the constant and the manifest together, so they cannot part again without something failing.

## Import paths

`relintio_agent` is the documented package. `ultimateprotector_agent` is the original name and remains a working alias — `relintio_agent` re-exports from it — so existing imports keep resolving. New code should use `relintio_agent`; internals not re-exported, such as `signed_json_request`, still live under the old name.

## After install

Start in observe mode. Watch a day of real traffic in the dashboard, confirm the requests you expect are scored the way you expect, and only then enforce. Never carve out login, registration, checkout or password reset to silence a false positive — those are the routes the agent exists for.

An install that has not been verified against the control plane is not an install: restart, open one public route the middleware handles, then enter that URL in Relintio and select **Verify target**.

## Links

- [Documentation](https://relintio.com/docs)
- [Python quickstart](https://relintio.com/docs/quickstart/python)
- [API reference](https://relintio.com/docs/api-reference)
- [Licenses](https://relintio.com/licenses)

## License

Proprietary. See [LICENSE](./LICENSE).
