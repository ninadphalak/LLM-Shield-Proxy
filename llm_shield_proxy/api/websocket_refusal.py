"""Websocket requests are refused, on the HTTP listener and on the Envoy one: the proxy cannot scan their frames."""

from __future__ import annotations

# 426 and no other status: on it Codex CLI goes on over HTTP at once, on others it tries again.
STATUS = 426
CODE = "websocket_not_supported"
MESSAGE = (
    "The proxy has no websocket support (the Realtime API), so nothing was sent. Connect this client to the "
    "provider directly, or use the provider's HTTP API through the proxy."
)


def opens_websocket(upgrade: str, protocol: str = "") -> bool:
    """Whether a request asks for a websocket, on any method: `upgrade` holds its `Upgrade` headers, joined,
    and `protocol` the `:protocol` of an HTTP/2 CONNECT. `Connection` is not read: a request without
    `Connection: Upgrade` opens no websocket by the standard, and is refused all the same."""
    return "websocket" in f"{upgrade},{protocol}".lower()
