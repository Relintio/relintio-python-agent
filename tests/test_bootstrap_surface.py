"""The zero-code bootstrap imports from `relintio_agent`, so that name has to hold.

`relintio_agent` is a two-module shim over `ultimateprotector_agent`, and the
`sitecustomize.py` the dashboard generates for UP_ASGI_APP installs reaches into
it for `wrap_asgi_app`. For two releases it reached for `relintio_agent.auto`,
which the shim has never had: the wrap silently never happened, and because the
import sat above the bootstrap's try block it was not silent either.

The generator is fixed elsewhere. What this pins down is the SDK's half of that
contract — the name the bootstrap imports, and the fail-open behaviour it relies
on — because the two live in different repositories and only meet in a
customer's interpreter.
"""

import importlib
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "agents/python/src"))


async def _demo_app(scope, receive, send):
    return None


def test_the_bootstrap_entry_point_is_importable_from_the_shim():
    # `from relintio_agent import wrap_asgi_app` is the exact line the generated
    # sitecustomize.py runs. Anything that breaks it breaks every auto install.
    module = importlib.import_module("relintio_agent")

    assert hasattr(module, "wrap_asgi_app")
    assert "wrap_asgi_app" in module.__all__


def test_it_wraps_the_app_when_the_environment_is_configured(monkeypatch):
    from relintio_agent import wrap_asgi_app

    monkeypatch.setenv("UP_LICENSE_KEY", "UP_LIVE_BOOTSTRAP_TEST")
    # Unroutable on purpose: wrapping must not need a reachable control plane.
    monkeypatch.setenv("UP_API_URL", "http://127.0.0.1:9")
    monkeypatch.delenv("UP_AGENT_DISABLE", raising=False)

    wrapped = wrap_asgi_app(_demo_app)

    assert wrapped is not _demo_app
    assert type(wrapped).__name__ == "UltimateProtectorMiddleware"


@pytest.mark.parametrize(
    "environment",
    [
        {},
        {"UP_LICENSE_KEY": "UP_LIVE_BOOTSTRAP_TEST"},
        {"UP_API_URL": "http://127.0.0.1:9"},
        {
            "UP_LICENSE_KEY": "UP_LIVE_BOOTSTRAP_TEST",
            "UP_API_URL": "http://127.0.0.1:9",
            "UP_AGENT_DISABLE": "1",
        },
    ],
)
def test_it_returns_the_app_untouched_when_it_cannot_or_must_not_wrap(monkeypatch, environment):
    # This runs on every interpreter start in someone else's process. A missing
    # variable, a typo, or a deliberate kill switch has to cost them nothing.
    from relintio_agent import wrap_asgi_app

    for name in ("UP_LICENSE_KEY", "UP_API_URL", "UP_AGENT_DISABLE"):
        monkeypatch.delenv(name, raising=False)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)

    assert wrap_asgi_app(_demo_app) is _demo_app
