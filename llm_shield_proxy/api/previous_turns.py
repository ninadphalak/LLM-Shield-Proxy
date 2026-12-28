"""Follow-up turns of a conversation that the provider keeps (Responses API, `previous_response_id`).

The client sends only the new question, and the reply can repeat a stand-in of an earlier turn.
With `X-Session-ID` the session vault knows that stand-in. Without it, the proxy keeps a copy of
the mapping of each request under the id of its reply, and a request that names that id starts
with the copy. The new reply's id then holds the old values and the new ones.

A copy belongs to the key and the role that made the request; for anyone else, and for a caller
without a key, there is none. Copies live as long as an unused session (SESSION_TTL_SECONDS): in
Redis when REDIS_URL is set, else in this process, at most MAX_SESSION_VAULTS of them.

When the earlier turn is not known, the reply says so in a header (UNKNOWN). A store that fails
or is slow counts as not known: a request without a session id is never refused for it.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from typing import Any, AsyncIterator, Dict, Optional

from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.request_walk import request_format
from llm_shield_proxy.engines.scan_cache import state_digest
from llm_shield_proxy.engines.vault import Vault, VaultStore

logger = logging.getLogger(__name__)

UNKNOWN = {"X-Shield-Previous-Response": "unknown"}
_REDIS_PREFIX = "vault:reply:v1:"
_STORE_WAIT_SECONDS = 1.0
# JSON longer than this is read in a worker thread.
_INLINE_BYTES = 64 * 1024

# Apart from the session store, so that these copies never push out a session.
memory_store = VaultStore()


def applies_to(path: str) -> bool:
    return request_format(path) == "openai responses"


def _copy_of(vault: Vault) -> Dict[str, Any]:
    known = vault.known_values
    found_with = state_digest(known.state) if known.state is not None else ""
    return {
        **vault.dump_state(),
        "stored_known": {value: f"{found_with}:{kind}" for value, kind in list(known.values.items())},
        "own_urls": vault.own_urls.listed(),
    }


async def _parsed(data: bytes) -> Any:
    try:
        return jsonio.loads(data) if len(data) <= _INLINE_BYTES else await asyncio.to_thread(jsonio.loads, data)
    except ValueError:
        return None


class Turn:
    """One Responses request without a session id."""

    def __init__(self, session_store: Any, virtual_key_id: str, role: str, vault: Vault) -> None:
        self._redis = getattr(session_store, "async_client", None)
        self._key_id, self._role, self._vault = virtual_key_id, role, vault
        self._found: Optional[str] = None
        self._complete = True
        self._keeps = False

    @property
    def headers(self) -> Dict[str, str]:
        """For the reply: UNKNOWN when it can hold a stand-in that this proxy cannot restore."""
        return {} if self._complete else UNKNOWN

    def _name(self, reply_id: str) -> str:
        owner = "\x00".join((self._key_id, self._role, reply_id))
        return hashlib.sha256(owner.encode("utf-8", "surrogatepass")).hexdigest()

    async def load(self, body: bytes) -> None:
        """Puts the values of the earlier turn into the vault. Before the scan, which must not give
        one of their stand-ins to a new value."""
        if b'"previous_response_id"' not in body:
            return
        request = await _parsed(body)
        previous = request.get("previous_response_id") if isinstance(request, dict) else None
        if not isinstance(previous, str) or self._key_id == "anonymous":
            return
        try:
            stored = await asyncio.wait_for(self._read(self._name(previous)), _STORE_WAIT_SECONDS)
            if stored:
                state = jsonio.loads(stored)
                self._vault.load_state(state)
                self._vault.own_urls.add(state["own_urls"])
                self._found, self._complete = previous, state["complete"]
        except Exception as exc:  # noqa: BLE001  # the header and the warning of `scanned` follow
            # Type name only: an error of the store can quote what it was asked.
            logger.warning("The values of an earlier turn could not be read (%s)", type(exc).__name__)

    def scanned(self, body: Any) -> None:
        """Reads the request as it goes out: the id it names, and whether the provider keeps the reply."""
        if not isinstance(body, dict):
            return
        previous = body.get("previous_response_id")
        if previous and previous != self._found:
            self._complete = False
        if not self._complete:
            logger.warning(
                "A request names an earlier reply whose values are not known here. A stand-in of that turn is "
                "not restored. See X-Shield-Previous-Response in the documentation."
            )
        self._keeps = settings.KEEP_VALUES_FOR_NEXT_TURN and body.get("store") is not False and self._key_id != "anonymous"

    async def keep(self, reply: Any) -> None:
        """Keeps the mapping under the id of `reply`, a response object."""
        reply_id = reply.get("id") if isinstance(reply, dict) else None
        if not self._keeps or not isinstance(reply_id, str) or not reply_id:
            return
        self._keeps = False
        try:
            copy = jsonio.dumps({**_copy_of(self._vault), "complete": self._complete}).decode()
            await asyncio.wait_for(self._write(self._name(reply_id), copy), _STORE_WAIT_SECONDS)
        except Exception as exc:  # noqa: BLE001  # the next turn is then told that it is not known
            logger.warning("The values of a turn could not be kept for the next one (%s)", type(exc).__name__)

    async def watch(self, stream: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        """`stream` unchanged. The mapping is kept before the event that names the reply goes on,
        so a client that has the id can use it."""
        rest = b""
        async for piece in stream:
            if self._keeps:
                *lines, rest = (rest + piece).split(b"\n")
                for line in lines:
                    if line.startswith(b"data:") and b'"response"' in line:
                        event = await _parsed(line[5:])
                        await self.keep(event.get("response") if isinstance(event, dict) else None)
                if len(rest) > settings.MAX_SSE_LINE_LENGTH:
                    self._keeps = False  # such a line ends the stream
            yield piece

    async def _read(self, name: str) -> Optional[str]:
        if self._redis is None:
            return getattr(memory_store.get_existing_vault(name, self._key_id), "copy", None)
        key = _REDIS_PREFIX + name
        async with self._redis.pipeline(transaction=False) as pipe:
            pipe.get(key)
            pipe.expire(key, settings.SESSION_TTL_SECONDS)
            stored, _ = await pipe.execute()
        return stored

    async def _write(self, name: str, copy: str) -> None:
        if self._redis is None:
            # An empty vault of the store, for its limits and its lifetime; the copy rides on it.
            memory_store.get_vault(name, self._key_id).copy = copy  # type: ignore[attr-defined]
        else:
            await self._redis.setex(_REDIS_PREFIX + name, settings.SESSION_TTL_SECONDS, copy)
