"""Loading a session vault from the session store, and what happens when the store fails.

The store (Redis when REDIS_URL is set) holds the vault that maps placeholders back to
the caller's values. When it cannot be reached, answers too slowly or fails:

* FAIL_CLOSED: `SessionStoreUnavailable` is raised and the caller answers HTTP 503.
  Nothing is forwarded.
* FAIL_OPEN: the request gets a vault that lives for this request only. The body is
  still redacted with it and the reply restored from it; nothing is saved for the
  session. The raw body is never forwarded.

Stored data the proxy cannot use (not a vault's shape) is treated like no stored data:
the request starts a new vault, as for unreadable JSON.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault, VaultStore

logger = logging.getLogger(__name__)

STORE_UNAVAILABLE_MESSAGE = (
    "The session store is unavailable, so the request was not forwarded. Retry later, or "
    "send the request without X-Session-ID."
)

# Vault fields that must be mappings of text to text for the vault to be usable.
_MAPPINGS = ("original_to_token", "token_to_original", "one_way_original_to_token")


class SessionStoreUnavailable(Exception):
    """The session store failed and SHIELD_FAILURE_MODE is FAIL_CLOSED."""


def _usable(vault: Any) -> bool:
    for name in _MAPPINGS:
        mapping = getattr(vault, name, {})
        if not isinstance(mapping, dict):
            return False
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in mapping.items()):
            return False
    counters = getattr(vault, "type_counters", {})
    return isinstance(counters, dict) and all(isinstance(v, int) for v in counters.values())


async def load_session_vault(store: Any, session_id: Optional[str], virtual_key_id: str) -> Vault:
    """The session's vault from `store`, created when the store has none, under the failure mode."""
    vault = await _load(store, session_id, virtual_key_id, create=True)
    return vault if vault is not None else _request_vault(session_id, virtual_key_id)


async def peek_session_vault(store: Any, session_id: Optional[str], virtual_key_id: str) -> Optional[Vault]:
    """The session's vault if the store holds one, else None, under the failure mode."""
    return await _load(store, session_id, virtual_key_id, create=False)


def _request_vault(session_id: Optional[str], virtual_key_id: str, save_callback: Any = None) -> Vault:
    if session_id:
        return Vault(session_id=session_id, virtual_key_id=virtual_key_id, save_callback=save_callback)
    return Vault(virtual_key_id=virtual_key_id, save_callback=save_callback)


async def _load(store: Any, session_id: Optional[str], virtual_key_id: str, create: bool) -> Optional[Vault]:
    try:
        if create:
            vault = await store.get_vault_async(session_id, virtual_key_id)
        else:
            peek = getattr(store, "get_existing_vault_async", None)
            if peek is not None:
                vault = await peek(session_id, virtual_key_id)
            else:
                vault = await store.get_vault_async(session_id, virtual_key_id)
    except Exception as exc:  # noqa: BLE001  # any store failure follows the failure mode
        if settings.SHIELD_FAILURE_MODE != "FAIL_OPEN":
            logger.error("Session store unavailable (%s): request refused (FAIL_CLOSED)", type(exc).__name__)
            raise SessionStoreUnavailable() from exc
        logger.warning(
            "Session store unavailable (%s): FAIL_OPEN, this request uses a vault that is not saved",
            type(exc).__name__,
        )
        return _request_vault(session_id, virtual_key_id)
    # The in-memory store holds live vault objects, never stored data, so it is not checked.
    if vault is not None and not isinstance(store, VaultStore) and not _usable(vault):
        logger.warning("Stored session vault has an unusable shape; starting a new vault for this session")
        return _request_vault(session_id, virtual_key_id, getattr(vault, "save_callback", None))
    return vault


def store_unavailable_body(client_format: str) -> Dict[str, Any]:
    from llm_shield_proxy.api.upstream_io import error_body

    return error_body(client_format, STORE_UNAVAILABLE_MESSAGE, "session_store_unavailable", 503)
