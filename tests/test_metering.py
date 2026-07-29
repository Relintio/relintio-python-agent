"""The two halves of the metering contract, in this runtime.

One: an allowed request is sampled, at the one rate the whole fleet uses. The
platform multiplies a reported ALLOW back up by
``UsageMeterService::ALLOW_SAMPLE_RATE``, so an agent reporting all of them
inflates the customer's meter a hundredfold, and an agent reporting none of them
leaves their dashboard showing no clean traffic at all.

Two: nothing a control plane can answer with may leave this agent holding an
empty ruleset — in memory or on disk. ``quota_exceeded`` used to do exactly
that: a billing state dropped the policy, wrote the empty state away, and the
site stayed unprotected across a restart.
"""

import asyncio
import functools
import pathlib
import sys

import httpx
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agents/python/src"))

from ultimateprotector_agent.client import (  # noqa: E402
    ALLOW_SAMPLE_RATE,
    UltimateProtectorClient,
)

KEY = "lk_live_metering_fixture"
API_URL = "https://api.example.test/v1"

CTX = {
    "ip": "203.0.113.7",
    "ua": "curl/8.4.0",
    "method": "GET",
    "host": "shop.example.test",
    "path": "/",
}


class Answers:
    """Answers /agent/verify with one body, swappable between calls."""

    def __init__(self, body):
        self.body = body
        self.log_calls = 0

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/agent/log"):
            self.log_calls += 1
            return httpx.Response(200, json={"ok": True})

        if isinstance(self.body, str):
            return httpx.Response(200, content=self.body.encode(), headers={"content-type": "application/json"})

        return httpx.Response(200, json=self.body)

    def install(self, monkeypatch):
        transport = httpx.MockTransport(self._handle)
        monkeypatch.setattr(
            httpx, "AsyncClient", functools.partial(httpx.AsyncClient, transport=transport)
        )
        monkeypatch.setattr(httpx, "Client", functools.partial(httpx.Client, transport=transport))
        return self


def _client() -> UltimateProtectorClient:
    return UltimateProtectorClient(license_key=KEY, api_url=API_URL, sync_interval_seconds=10)


def test_allow_sample_rate_is_one_percent():
    # The literal is the point: it has to match
    # UsageMeterService::ALLOW_SAMPLE_RATE on the platform, and the platform
    # cannot read this file to find out.
    assert ALLOW_SAMPLE_RATE == 0.01


def test_the_sample_rate_is_not_something_an_install_can_change():
    # One install choosing its own rate makes the platform's correction wrong by
    # whatever factor it chose, silently, on that customer's bill.
    assert _client().allow_sample_rate == 0.01

    with pytest.raises(TypeError):
        UltimateProtectorClient(
            license_key=KEY, api_url=API_URL, sync_interval_seconds=10, allow_sample_rate=1.0
        )


def test_only_allowed_requests_are_sampled(monkeypatch):
    answers = Answers({"status": "success"}).install(monkeypatch)
    client = _client()

    async def drive():
        # Blocks and challenges are the security record. The platform counts
        # them at face value, so every one of them is reported.
        for _ in range(25):
            await client.log_block("Bot Signature", "bot_signature", CTX)
            await client.log_challenge("Risk Score", "challenge_score", CTX)
        await asyncio.gather(*list(client._background_tasks))

    asyncio.run(drive())
    assert answers.log_calls == 50, "a security event was sampled out; only allows may be"

    answers.log_calls = 0

    async def drive_allows():
        # At 1% over 2000 draws the odds of this failing on a correct
        # implementation are nil.
        for _ in range(2000):
            await client.log_allow("Clean Traffic", None, CTX)
        await asyncio.gather(*list(client._background_tasks))

    asyncio.run(drive_allows())

    assert answers.log_calls != 2000, "every allow was reported; clean traffic is not being sampled"
    assert answers.log_calls < 400, (
        f"{answers.log_calls} of 2000 allows reported; the rate is far above 1%"
    )


UNRECOGNISED = [
    # The removed status is deliberately still exercised: an old deployment may
    # still emit it, and it must now be as inert as any other word this agent
    # does not know.
    '{"status":"quota_exceeded"}',
    '{"status":"something_new"}',
    "{}",
    '{"error":"internal"}',
    '{"status":"success"}',
    '{"status":"success","encrypted":true,"payload":"bm90LWEtcGF5bG9hZA=="}',
]


@pytest.mark.parametrize("body", UNRECOGNISED)
def test_an_unrecognised_response_does_not_clear_the_cached_policy(monkeypatch, body):
    Answers(body).install(monkeypatch)
    client = _client()

    # Seed a policy the way a successful sync would have left one.
    cached = {"bot_ua_regex": "curl", "rules_version": 4}
    client.rules = cached
    client.status = "success"

    saved = []
    monkeypatch.setattr(client, "_save_to_disk", lambda: saved.append(True))

    asyncio.run(client.refresh_rules(domain="shop.example.test"))

    assert client.rules is cached, f"{body} cleared the cached policy"
    assert client.status != "expired", f"{body} stood the agent down"
    assert saved == [], f"{body} was written to the disk cache"


@pytest.mark.parametrize("status", ["expired", "outdated"])
def test_a_recognised_licence_state_still_stands_the_agent_down(monkeypatch, status):
    # The counterweight. `expired` and `outdated` are licence states this agent
    # recognises and documents; removing them is not what the test above is for,
    # and without this one an agent that ignored every response would pass.
    Answers({"status": status}).install(monkeypatch)
    client = _client()
    client.rules = {"bot_ua_regex": "curl"}
    client.status = "success"
    monkeypatch.setattr(client, "_save_to_disk", lambda: None)

    asyncio.run(client.refresh_rules(domain="shop.example.test"))

    assert client.status == "expired"
    assert client.rules is None
