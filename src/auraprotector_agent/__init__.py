"""Compatibility import path.

The distribution name on PyPI is `relintio-agent`.

Historically the internal module path was `ultimateprotector_agent`.
To reduce confusion for new users, we provide `relintio_agent` as
an alias that re-exports the public API.

Both imports are supported:

    from relintio_agent.asgi import UltimateProtectorMiddleware
    from ultimateprotector_agent.asgi import UltimateProtectorMiddleware
"""

from ultimateprotector_agent.asgi import UltimateProtectorMiddleware
from ultimateprotector_agent.auto import config_from_env, wrap_asgi_app

__all__ = ["UltimateProtectorMiddleware", "config_from_env", "wrap_asgi_app"]
