"""Conformance against contracts/passport-v2-vectors.json.

The vectors are shared by all twelve SDKs. A failure here means this agent
disagrees with the challenge server, which in production means visitors who
passed the challenge get blocked.
"""

import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agents/python/src"))

from ultimateprotector_agent.passport import (  # noqa: E402
    clamp_ttl,
    mint_passport,
    passport_binding,
    sign_request,
    signing_headers,
    verify_passport,
)

VECTORS = json.loads((ROOT / "contracts/passport-v2-vectors.json").read_text())
KEY = VECTORS["license_key"]
UA = VECTORS["user_agent"]
LANG = VECTORS["accept_language"]
NOW = VECTORS["now"]


@pytest.mark.parametrize("case", VECTORS["binding"], ids=lambda c: c["user_agent"][:24] or "empty")
def test_binding(case):
    assert passport_binding(KEY, case["user_agent"], case["accept_language"]) == case["expect"]


@pytest.mark.parametrize("case", VECTORS["mint"], ids=lambda c: f"ttl{c['ttl']}")
def test_mint(case):
    assert mint_passport(case["ttl"], KEY, UA, LANG, NOW) == case["expect"]


@pytest.mark.parametrize("case", VECTORS["verify"], ids=lambda c: c["name"])
def test_verify(case):
    payload = verify_passport(case["token"], KEY, UA, LANG, NOW)
    assert (payload is not None) is case["expect_valid"]
    if case.get("expect_ttl") is not None:
        assert payload["ttl"] == case["expect_ttl"]


def test_signing():
    case = VECTORS["signing"]
    assert sign_request(case["body"], KEY, case["timestamp"], case["nonce"]) == case["expect"]


def test_round_trip():
    minted = mint_passport(3600, KEY, UA, LANG)
    assert verify_passport(minted, KEY, UA, LANG) is not None
    # A different client must not be able to use it.
    assert verify_passport(minted, KEY, "curl/8.4.0", LANG) is None


def test_ttl_is_clamped():
    assert clamp_ttl(10) == 300
    assert clamp_ttl(99_999_999) == 604800
    assert clamp_ttl(86400) == 86400
    assert clamp_ttl("nonsense") == 86400


def test_signing_headers_are_well_formed():
    headers = signing_headers('{"a":1}', KEY)
    nonce = headers["X-Relintio-Nonce"]

    assert headers["X-Relintio-Signature"].startswith("v1=")
    assert len(headers["X-Relintio-Signature"]) == 3 + 64
    assert 16 <= len(nonce) <= 128
    # Fresh per request, or the server rejects the second call as a replay.
    assert signing_headers('{"a":1}', KEY)["X-Relintio-Nonce"] != nonce
