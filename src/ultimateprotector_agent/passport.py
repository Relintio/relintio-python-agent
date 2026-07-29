"""Relintio agent protocol v2 — passport and request signing.

Implements contracts/agent-protocol-v2.md. Verified against
contracts/passport-v2-vectors.json by the shared conformance suite.

Nothing here touches the network: the edge must keep deciding when the control
plane is unreachable, so a passport is verifiable with the licence key alone.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Mapping

__all__ = [
    "passport_binding",
    "verify_passport",
    "mint_passport",
    "sign_request",
    "signing_headers",
    "PASSPORT_COOKIE",
    "CLOCK_SKEW_SECONDS",
]

PASSPORT_COOKIE = "relintio_passport"

#: Absorbs clock drift between the challenge server and this agent.
CLOCK_SKEW_SECONDS = 60

#: Bounds on a ttl arriving from the challenge server. Signed, but a bug
#: upstream must not be able to mint a ten-year cookie.
_MIN_TTL = 300
_MAX_TTL = 604800


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(value: str) -> bytes | None:
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception:
        return None


def passport_binding(license_key: str, user_agent: str, accept_language: str) -> str:
    """The client properties a passport is tied to.

    ``user_agent`` and ``accept_language`` must be the raw header values as
    received. Trimming, lowercasing or truncating them here makes this agent
    disagree with the challenge server and locks every visitor out.
    """
    joined = "|".join([license_key, user_agent or "", accept_language or ""])
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def verify_passport(
    value: str | None,
    license_key: str,
    user_agent: str,
    accept_language: str,
    now: int | None = None,
) -> dict[str, Any] | None:
    """Verify a v2 pass token or passport cookie.

    Returns the payload, or ``None`` when the value is malformed, forged,
    expired, or bound to a different client.
    """
    if not isinstance(value, str) or not value.startswith("v2."):
        return None

    parts = value.split(".")
    if len(parts) != 3:
        return None

    raw = _b64url_decode(parts[1])
    signature = _b64url_decode(parts[2])
    if not raw or not signature:
        return None

    expected = hmac.new(license_key.encode("utf-8"), raw, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, signature):
        return None

    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None

    moment = int(time.time()) if now is None else int(now)
    try:
        expires = int(payload.get("exp", 0))
    except (TypeError, ValueError):
        return None
    if expires + CLOCK_SKEW_SECONDS < moment:
        return None

    bound = str(payload.get("b", ""))
    if not hmac.compare_digest(bound, passport_binding(license_key, user_agent, accept_language)):
        return None

    return payload


def mint_passport(
    ttl: int,
    license_key: str,
    user_agent: str,
    accept_language: str,
    now: int | None = None,
) -> str:
    """Build the cookie value this agent sets after a successful exchange."""
    moment = int(time.time()) if now is None else int(now)
    payload = {
        "v": 2,
        "exp": moment + int(ttl),
        "b": passport_binding(license_key, user_agent, accept_language),
    }
    # separators matter: the signature covers these exact bytes.
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(license_key.encode("utf-8"), raw, hashlib.sha256).digest()

    return f"v2.{_b64url_encode(raw)}.{_b64url_encode(signature)}"


def clamp_ttl(ttl: Any) -> int:
    """Keep a signed-but-implausible ttl inside sane bounds."""
    try:
        value = int(ttl)
    except (TypeError, ValueError):
        value = 86400
    return max(_MIN_TTL, min(value, _MAX_TTL))


def sign_request(body: str | bytes, license_key: str, timestamp: int, nonce: str) -> str:
    """Signature for one ingest call.

    ``body`` must be the exact bytes that will be transmitted. Hashing a dict
    and letting an HTTP client re-serialise it produces a signature the server
    cannot reproduce.
    """
    payload = body.encode("utf-8") if isinstance(body, str) else body
    base = f"v1:{int(timestamp)}:{nonce}:{hashlib.sha256(payload).hexdigest()}"

    return hmac.new(license_key.encode("utf-8"), base.encode("utf-8"), hashlib.sha256).hexdigest()


def signing_headers(body: str | bytes, license_key: str) -> Mapping[str, str]:
    """Ready-made headers for an ingest call. Nonce is fresh per request."""
    timestamp = int(time.time())
    nonce = secrets.token_urlsafe(18)[:24]

    return {
        "X-Relintio-Timestamp": str(timestamp),
        "X-Relintio-Nonce": nonce,
        "X-Relintio-Signature": "v1=" + sign_request(body, license_key, timestamp, nonce),
    }
