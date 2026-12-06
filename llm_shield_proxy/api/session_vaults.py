"""Loading a session vault from the session store, and what happens when the store fails.

The store (Redis when REDIS_URL is set) holds the vault that maps placeholders back to
the caller's values. When it cannot be reached, answers too slowly or fails while the
vault loads:

* FAIL_CLOSED: `SessionStoreUnavailable` is raised and the caller answers HTTP 503.
  Nothing is forwarded.
* FAIL_OPEN: the request gets a vault that lives for this request only. The body is
  still redacted with it and the reply restored from it; nothing is saved for the
  session. It holds at most VAULT_MAX_ENTRIES_PER_SESSION values, like a session vault.
  The raw body is never forwarded.

With Redis, each new value is also claimed in the store while the request is redacted.
A store error there (`STORE_ERRORS`) is answered with `store_failure_response`, HTTP
503, in both failure modes: part of the body may already carry tokens no vault can
restore, and nothing raw may leave.

Stored data the proxy cannot read is the Redis vault loader's concern
(`engines/vault.py`): it is ignored, or repaired, and the request goes on.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional, Tuple, Type

from starlette.responses import JSONResponse

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault, _session_entry_cap

logger = logging.getLogger(__name__)

STORE_UNAVAILABLE_MESSAGE = (
    "The session store is unavailable, so the request was not forwarded. Retry later, or "
    "send the request without X-Session-ID."
)

try:
    from redis.exceptions import RedisError as _RedisError

    # Errors the session store raises. Never log one with its message: redis-py puts the
    # command in it, and a claim's command carries the value being claimed.
    STORE_ERRORS: Tuple[Type[BaseException], ...] = (_RedisError,)
except ImportError:  # pragma: no cover  # redis is only needed with REDIS_URL
    STORE_ERRORS = ()


class SessionStoreUnavailable(Exception):
    """The session store failed and SHIELD_FAILURE_MODE is FAIL_CLOSED."""


async def load_session_vault(store: Any, session_id: Optional[str], virtual_key_id: str) -> Vault:
    """The session's vault from `store`, created when the store has none, under the failure mode."""
    vault = await _load(store, session_id, virtual_key_id, create=True)
    return vault if vault is not None else _request_vault(session_id, virtual_key_id)


async def peek_session_vault(store: Any, session_id: Optional[str], virtual_key_id: str) -> Optional[Vault]:
    """The session's vault if the store holds one, else None, under the failure mode."""
    return await _load(store, session_id, virtual_key_id, create=False)


def _request_vault(session_id: Optional[str], virtual_key_id: str) -> Vault:
    vault = Vault(session_id=session_id, virtual_key_id=virtual_key_id) if session_id else Vault(
        virtual_key_id=virtual_key_id
    )
    vault.max_entries = _session_entry_cap()
    return vault


async def _load(store: Any, session_id: Optional[str], virtual_key_id: str, create: bool) -> Optional[Vault]:
    try:
        if create:
            return await store.get_vault_async(session_id, virtual_key_id)
        peek = getattr(store, "get_existing_vault_async", None)
        if peek is not None:
            return await peek(session_id, virtual_key_id)
        return await store.get_vault_async(session_id, virtual_key_id)
    except Exception as exc:  # noqa: BLE001  # any store failure follows the failure mode
        if settings.SHIELD_FAILURE_MODE != "FAIL_OPEN":
            logger.error("Session store unavailable (%s): request refused (FAIL_CLOSED)", type(exc).__name__)
            raise SessionStoreUnavailable() from exc
        logger.warning(
            "Session store unavailable (%s): FAIL_OPEN, this request uses a vault that is not saved",
            type(exc).__name__,
        )
        return _request_vault(session_id, virtual_key_id)


def store_unavailable_body(client_format: str) -> Dict[str, Any]:
    from llm_shield_proxy.api.upstream_io import error_body

    return error_body(client_format, STORE_UNAVAILABLE_MESSAGE, "session_store_unavailable", 503)


def store_failure_response(client_format: str, exc: BaseException) -> JSONResponse:
    """HTTP 503 for a store error while the request's values were claimed. Type name only."""
    logger.error("Session store failed while the request was redacted (%s): request refused", type(exc).__name__)
    return JSONResponse(status_code=503, content=store_unavailable_body(client_format))
