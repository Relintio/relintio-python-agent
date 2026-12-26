"""What this agent does when `POST /agent/challenge/init` returns no token.

The endpoint answers in three shapes, and an agent that cannot tell them apart
gets one of them wrong:

  redirect    — a token came back; the visitor goes to /security-check.
  disabled    — a policy answer carrying `fallback`. `allow` passes the visitor
                through, `block` and absent block them.
  unavailable — the call failed: timeout, refused connection, unreadable body.
                No challenge was issued, so nothing was passed, and the engine's
                own verdict on this visitor still stands.

Reading only the token collapses the first two, and a customer who switched the
challenge off to stop bouncing real visitors has them blocked anyway — the
mirror image of the defect the three-case shape exists to fix. Reading the
policy but treating a failed call as an allow makes an unreachable token service
the way in for traffic the engine already judged suspicious enough to challenge.
Both halves are asserted here.
"""

import asyncio
import functools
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

KEY = "lk_live_challenge_outcome"
API_URL = "https://api.example.test/v1"


def _install(monkeypatch, handler):
    """Answer every outbound call with `handler` instead of the network."""
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        httpx, "AsyncClient", functools.partial(httpx.AsyncClient, transport=transport)
    )
    monkeypatch.setattr(
        httpx, "Client", functools.partial(httpx.Client, transport=transport)
    )


def _answering(monkeypatch, body):
    _install(monkeypatch, lambda request: httpx.Response(200, json=body))


def _failing(monkeypatch):
    def handler(request):
        raise httpx.ConnectError("control plane unreachable", request=request)

    _install(monkeypatch, handler)


def _challenge(scope_path="/checkout"):
    """Drive `_respond_challenge` and collect whatever it sent.

    Returns (handled, sent): `handled` is the responder's own answer to "is this
    visitor finished with", which is what every caller branches on.
    """
    sent = []

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "path": scope_path, "scheme": "https", "client": ("203.0.113.7", 1)}
    handled = asyncio.run(_respond_challenge(send, scope, {"host": "shop.example.test"}, KEY, API_URL))

    return handled, sent


def _status(sent):
    assert sent, "nothing was sent to the visitor at all"
    return sent[0]["status"]


def test_a_token_sends_the_visitor_to_the_challenge(monkeypatch):
    _answering(monkeypatch, {"token": "t" * 40})

    handled, sent = _challenge()

    assert handled is True
    assert _status(sent) == 302


def test_the_licences_own_allow_fallback_sends_nothing(monkeypatch):
    """The one case where a visitor in the challenge band goes through.

    The customer switched the challenge off and chose what happens instead;
    answering them with the block page anyway is the whole point of the fix.
    """
    _answering(monkeypatch, {"status": "challenge_disabled", "fallback": "allow"})

    handled, sent = _challenge()

    assert sent == [], "the visitor was answered on a licence whose fallback is allow"
    assert handled is False


def test_the_block_fallback_blocks(monkeypatch):
    _answering(monkeypatch, {"status": "challenge_disabled", "fallback": "block"})

    handled, sent = _challenge()

    assert handled is True
    assert _status(sent) == 403


def test_a_disabled_challenge_with_no_fallback_blocks(monkeypatch):
    """Absent is not `allow`. The platform's own default is block."""
    _answering(monkeypatch, {"status": "challenge_disabled"})

    handled, sent = _challenge()

    assert handled is True
    assert _status(sent) == 403


def test_an_unrecognised_fallback_blocks(monkeypatch):
    """`allow` is the only value that clears it — the safe reading of a field
    this agent could not parse."""
    _answering(monkeypatch, {"status": "challenge_disabled", "fallback": "maybe"})

    handled, sent = _challenge()

    assert handled is True
    assert _status(sent) == 403


def test_an_unreachable_control_plane_blocks(monkeypatch):
    """The invariant the whole fleet shares. A challenge that could not be
    issued is not a challenge anyone passed."""
    _failing(monkeypatch)

    handled, sent = _challenge()

    assert handled is True
    assert _status(sent) == 403


def test_a_response_with_neither_a_policy_nor_a_token_blocks(monkeypatch):
    """The other half of unavailable: reachable, answered, and the answer
    carries nothing to act on."""
    _answering(monkeypatch, {})

    handled, sent = _challenge()

    assert handled is True
    assert _status(sent) == 403


# --- and the same thing through the middleware, which is where it is decided ---
#
# `_respond_challenge` returning False is only half the contract: every caller
# does `return` on the strength of it, so a caller that ignores the answer
# leaves the request with no response at all — worse than the block it replaced.


# A ladder that puts the request below into the challenge band and nowhere
# else. The rungs are the control plane's to send, so a test that wants a
# particular band has to state the policy that produces it rather than assume
# one. These numbers are invented for this test and are deliberately not the
# ones the fleet runs: a fixture naming the real ladder would put it back into a
# published package.
_CHALLENGE_BAND_POLICY = {
    "enforcement": {
        "thresholds": {"ALLOW": 0, "SLOW": 11, "CHALLENGE": 22, "DECOY": 91, "BLOCK": 92},
    }
}


def _drive(monkeypatch, ip):
    """Run one request the engine scores into the challenge band all the way
    through the middleware, and report what the visitor got.

    A UA under ten characters, no `Accept-Language` and a generic `Accept` add
    up to a score that clears CHALLENGE and not DECOY under the policy above, so
    the challenge outcome is the only thing that decides this request.
    """
    reached = []

    async def app(scope, receive, send):
        reached.append(scope["path"])

    middleware = UltimateProtectorMiddleware(app, license_key=KEY, api_url=API_URL)

    async def challenge_band_policy(domain):
        return _CHALLENGE_BAND_POLICY

    monkeypatch.setattr(middleware.client, "get_rules", challenge_band_policy)

    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/checkout",
        "scheme": "https",
        "client": (ip, 1),
        "headers": [(b"host", b"shop.example.test"), (b"user-agent", b"curl/8.4")],
    }

    asyncio.run(middleware(scope, receive, send))

    return reached, sent


def test_the_visitor_reaches_the_application_on_the_allow_fallback(monkeypatch):
    _answering(monkeypatch, {"status": "challenge_disabled", "fallback": "allow"})

    reached, sent = _drive(monkeypatch, "203.0.113.21")

    assert reached == ["/checkout"], f"the application was never reached; sent {sent}"


def test_the_visitor_is_blocked_when_the_control_plane_is_unreachable(monkeypatch):
    _failing(monkeypatch)

    reached, sent = _drive(monkeypatch, "203.0.113.22")

    assert reached == [], "a visitor in the challenge band reached the application"
    assert _status(sent) == 403
