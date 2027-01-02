"""Each request starts with nothing of the one before it on the same connection.

What the proxy keeps for one request (the characters it may still scan, the caller's policy, the values sent as
written) is in context variables. uvicorn starts the next request of a kept-open connection with the context in
which the last body was read to its end, so these went along. The scan limit of one request then added up over
all requests of a connection, and a long chat was refused for good.
"""

from __future__ import annotations

import contextvars
from typing import Any, Tuple

from llm_shield_proxy.core.config import agent_identity_ctx, request_policy_ctx
from llm_shield_proxy.engines import pii_engine, request_walk, scan_cache, sent_values, url_scan, vault
from llm_shield_proxy.observability.audit import route_rule_ctx, upstream_provider_ctx

OF_ONE_REQUEST: Tuple["contextvars.ContextVar[Any]", ...] = (
    request_policy_ctx,
    agent_identity_ctx,
    route_rule_ctx,
    upstream_provider_ctx,
    url_scan._REQUEST_STATE,
    sent_values._sent,
    scan_cache._scope,
    request_walk._request_explicit_keys,
    request_walk._every_field,
    pii_engine._scan_budget,
    pii_engine._LABELED_MEMO,
    pii_engine._FIELD_LABEL,
    pii_engine._FIELD_NAMES_A_NUMBER,
    pii_engine._reference_memo,
    pii_engine._ANSWERS,
    vault._new_values_ctx,
    vault._replaced_values_ctx,
)
_DEFAULTS = contextvars.Context()


class FreshRequest:
    """ASGI layer around all others."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") in ("http", "websocket"):
            for variable in OF_ONE_REQUEST:
                default = _DEFAULTS.run(variable.get)
                if variable.get() is not default:
                    variable.set(default)
        await self.app(scope, receive, send)
