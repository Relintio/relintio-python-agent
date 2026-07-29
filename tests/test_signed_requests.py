"""Every outbound call must carry a signature over the bytes it actually sends.

The assertions below never recompute the signature from the payload the caller
handed in — always from the body captured off the wire. That distinction is the
whole test: a body re-serialised by the HTTP client after signing still parses
as the intended JSON, so only hashing the transmitted bytes reveals that the
server would reject it.
"""

import asyncio
import functools
import hashlib
import hmac
import json
import pathlib
import sys

import httpx
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agents/python/src"))

from ultimateprotector_agent.asgi import (  # noqa: E402
    UltimateProtectorMiddleware,
    _respond_challenge,
)
from ultimateprotector_agent.client import (  # noqa: E402
    GeoLookupCache,
    UltimateProtectorClient,
    signed_json_request,
)

KEY = "lk_live_signing_fixture"
API_URL = "https://api.example.test/v1"

#: A user agent with non-ASCII characters. httpx encodes JSON with
#: ensure_ascii=False and the agent with ensure_ascii=True, so this is the input
#: that makes a re-serialised body diverge from the signed one; an all-ASCII
#: payload would let the bug through on some httpx versions.
UNICODE_UA = "Mozilla/5.0 (café; ✓ Bot)"


class Interceptor:
    """Captures outbound requests instead of letting them reach the network."""

    def __init__(self, response):
        self.requests = []
        self._response = response

    def _handle(self, request: httpx.Request) -> httpx.Response:
        # Read now: httpx streams the body, and after the client context exits
        # there is nothing left to inspect.
        request.read()
        self.requests.append(request)
        return httpx.Response(200, json=self._response)

    def install(self, monkeypatch):
        transport = httpx.MockTransport(self._handle)
        # The agent builds its clients inline with no seam for a caller-supplied
        # transport, so the transport is bound onto the constructors themselves.
        # The originals are captured by the partials before the patch lands.
        monkeypatch.setattr(
            httpx, "AsyncClient", functools.partial(httpx.AsyncClient, transport=transport)
        )
        monkeypatch.setattr(
            httpx, "Client", functools.partial(httpx.Client, transport=transport)
        )
        return self

    def only(self, expected_path: str) -> httpx.Request:
        assert len(self.requests) == 1, f"expected exactly one call, got {len(self.requests)}"
        request = self.requests[0]
        assert request.url.path.endswith(expected_path)
        return request


def assert_signed(request: httpx.Request) -> dict:
    """Recompute the protocol signature from the captured body and compare."""
    timestamp = request.headers["X-Relintio-Timestamp"]
    nonce = request.headers["X-Relintio-Nonce"]

    base = f"v1:{int(timestamp)}:{nonce}:{hashlib.sha256(request.content).hexdigest()}"
    expected = hmac.new(KEY.encode("utf-8"), base.encode("utf-8"), hashlib.sha256).hexdigest()

    assert request.headers["X-Relintio-Signature"] == f"v1={expected}"
    # content= bypasses the Content-Type httpx would infer from json=, and the
    # ingest endpoint parses on that header.
    assert request.headers["content-type"] == "application/json"

    return json.loads(request.content)


async def _noop_app(scope, receive, send):
    return None


def _client() -> UltimateProtectorClient:
    return UltimateProtectorClient(
        license_key=KEY, api_url=API_URL, sync_interval_seconds=10
    )


def test_verify_call_is_signed(monkeypatch):
    intercepted = Interceptor({"status": "success", "encrypted": False, "payload": None})
    intercepted.install(monkeypatch)

    asyncio.run(_client().refresh_rules(domain="shop.example.test"))

    body = assert_signed(intercepted.only("/agent/verify"))
    assert body["domain"] == "shop.example.test"


def test_log_call_is_signed(monkeypatch):
    intercepted = Interceptor({"ok": True})
    intercepted.install(monkeypatch)
    client = _client()

    async def drive():
        await client.log_block(
            "Bot Signature",
            "bot_signature",
            {
                "ip": "203.0.113.7",
                "ua": UNICODE_UA,
                "method": "GET",
                "host": "shop.example.test",
                "path": "/",
            },
        )
        # Telemetry is posted from a fire-and-forget task, so nothing has reached
        # the transport until those tasks are drained.
        await asyncio.gather(*list(client._background_tasks))

    asyncio.run(drive())

    body = assert_signed(intercepted.only("/agent/log"))
    assert body["user_agent"] == UNICODE_UA


def test_geo_lookup_is_signed(monkeypatch):
    intercepted = Interceptor({"country": "de"})
    intercepted.install(monkeypatch)
    cache = GeoLookupCache(api_url=API_URL, license_key=KEY)

    assert asyncio.run(cache.lookup("203.0.113.7")) == "DE"

    body = assert_signed(intercepted.only("/agent/geo-lookup"))
    assert body["ip"] == "203.0.113.7"


def test_heartbeat_is_signed(monkeypatch):
    intercepted = Interceptor({"ok": True})
    intercepted.install(monkeypatch)
    middleware = UltimateProtectorMiddleware(_noop_app, license_key=KEY, api_url=API_URL)

    # Called directly rather than via _maybe_heartbeat, which posts from a daemon
    # thread the test has no handle to join.
    middleware._send_heartbeat_sync("shop.example.test")

    body = assert_signed(intercepted.only("/agent/heartbeat"))
    assert body["domain"] == "shop.example.test"


def test_challenge_init_is_signed(monkeypatch):
    intercepted = Interceptor({"token": "t" * 40})
    intercepted.install(monkeypatch)
    sent = []

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "path": "/checkout", "scheme": "https", "client": ("203.0.113.7", 1)}
    asyncio.run(_respond_challenge(send, scope, {"host": "shop.example.test"}, KEY, API_URL))

    body = assert_signed(intercepted.only("/agent/challenge/init"))
    assert body["return_url"] == "https://shop.example.test/checkout"
    # A redirect rather than the block page proves the signed init was accepted.
    assert sent[0]["status"] == 302


def test_httpx_would_encode_the_body_differently():
    """Guards the guard.

    If httpx's encoder ever agreed byte-for-byte with ours, the tests above would
    still pass with the payload handed to json= after signing — i.e. they would
    pass for the wrong reason. This fails loudly the day that stops being true.
    """
    payload = {"user_agent": UNICODE_UA}
    signed_body, _ = signed_json_request(payload, KEY)
    httpx_body = httpx.Request("POST", "https://example.test", json=payload).content

    assert signed_body.encode("utf-8") != httpx_body
