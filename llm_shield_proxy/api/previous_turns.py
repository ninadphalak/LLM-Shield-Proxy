"""Follow-up turns of a conversation that the provider keeps (Responses API, `previous_response_id`).

The client sends only the new question, and the reply can repeat a stand-in of an earlier turn.
With `X-Session-ID` the session vault knows that stand-in. Without it, the proxy keeps a copy of
the mapping of each request under the id of its reply, and a request that names that id starts
with the copy. The new reply's id then holds the old values and the new ones.

A copy belongs to the key and the role that made the request; for anyone else, and for a caller
without a key, there is none. Copies live as long as an unused session (SESSION_TTL_SECONDS): in
Redis when REDIS_URL is set, else in this process, at most MAX_SESSION_VAULTS of them and
MEMORY_LIMIT_BYTES in all.

When the earlier turn is not known, the reply says so in a header (UNKNOWN). A store that fails
or is slow counts as not known: a request is never refused for it here, and the store is left
alone for a while, so that not every request waits for it.

A request with `X-Session-ID` uses its session and nothing else. It gets the header when it names
the reply to a request without one, whose values the session does not have.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, Optional

from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.request_walk import request_format
from llm_shield_proxy.engines.scan_cache import state_digest
from llm_shield_proxy.engines.vault import Vault, VaultStore

logger = logging.getLogger(__name__)

UNKNOWN = {"X-Shield-Previous-Response": "unknown"}
_REDIS_PREFIX = "vault:reply:v1:"
_STORE_WAIT_SECONDS = 1.0
# After a failure of the store, no call to it for this long.
_PAUSE_SECONDS = 10.0
# For the copies in the memory of one process. An empty one takes about 4.5 KB.
MEMORY_LIMIT_BYTES = 32 * 1024 * 1024
_SLOT_BYTES = 4608
# JSON longer than this is read and written in a worker thread.
_INLINE_BYTES = 64 * 1024

_paused_until = 0.0


class StorePaused(Exception):
    """The store failed, now or a moment ago."""


class ReplyCopies(VaultStore):
    """Copies in memory. Each rides on an empty vault of the store, for its count and its lifetime.
    Past `max_bytes` the least recently used go first. A copy larger than that is not kept."""

    def __init__(self, max_bytes: int = MEMORY_LIMIT_BYTES, **limits: Any) -> None:
        super().__init__(**limits)
        self.max_bytes, self.held_bytes = max_bytes, 0
        self._copies: Dict[str, bytes] = {}

    def put(self, name: str, virtual_key_id: str, copy: bytes) -> None:
        if _SLOT_BYTES + len(copy) > self.max_bytes:
            return
        self.get_vault(name, virtual_key_id)
        place = f"{virtual_key_id}:{name}"
        with self._lock:
            if place not in self._sessions:
                return  # another thread's reply took the place
            self._forget_copy(place)
            self._copies[place] = copy
            self.held_bytes += _SLOT_BYTES + len(copy)
            while self.held_bytes > self.max_bytes and self._sessions:
                self._drop(next(iter(self._sessions)))

    def read(self, name: str, virtual_key_id: str) -> Optional[bytes]:
        if self.get_existing_vault(name, virtual_key_id) is None:  # this renews its lifetime
            return None
        with self._lock:
            return self._copies.get(f"{virtual_key_id}:{name}")

    def _forget_copy(self, place: str) -> None:
        copy = self._copies.pop(place, None)
        if copy is not None:
            self.held_bytes -= _SLOT_BYTES + len(copy)

    def _drop(self, vault_key: str) -> None:
        self._forget_copy(vault_key)
        super()._drop(vault_key)


# Apart from the session store, so that these copies never push out a session.
memory_store = ReplyCopies()


def applies_to(path: str) -> bool:
    return request_format(path) == "openai responses"


def _copy_of(vault: Vault, complete: bool) -> bytes:
    known = vault.known_values
    found_with = state_digest(known.state) if known.state is not None else ""
    return jsonio.dumps({
        **vault.dump_state(),
        "stored_known": {value: f"{found_with}:{kind}" for value, kind in list(known.values.items())},
        "own_urls": vault.own_urls.listed(),
        "complete": complete,
    })


def _is_large(vault: Vault) -> bool:
    """Whether the copy can pass _INLINE_BYTES, by a count that is never too low: a character takes
    at most 6 bytes, a value stands in the copy three times and its stand-in four times, and 128
    bytes per value hold the names of types, the digest and the punctuation."""
    total = 1024 + 6 * sum(map(len, vault.own_urls.listed()))
    for values in (vault.original_to_token, vault.one_way_original_to_token):
        if 128 * len(values) > _INLINE_BYTES:
            return True
        total += sum(128 + 24 * (len(value) + len(token)) for value, token in values.items())
    return total > _INLINE_BYTES


async def _written(vault: Vault, complete: bool) -> bytes:
    return await asyncio.to_thread(_copy_of, vault, complete) if _is_large(vault) else _copy_of(vault, complete)


async def _parsed(data: bytes) -> Any:
    try:
        return jsonio.loads(data) if len(data) <= _INLINE_BYTES else await asyncio.to_thread(jsonio.loads, data)
    except ValueError:
        return None


class Turn:
    """One Responses request."""

    def __init__(self, session_store: Any, virtual_key_id: str, role: str, vault: Vault, in_session: bool = False) -> None:
        self._in_session = in_session
        self._redis = getattr(session_store, "async_client", None)
        self._key_id, self._role, self._vault = virtual_key_id, role, vault
        self._found: Optional[str] = None
        self._complete = True
        self._keeps = False
        self._store_failed = False

    @property
    def headers(self) -> Dict[str, str]:
        """For the reply: UNKNOWN when it can hold a stand-in that this proxy cannot restore."""
        return {} if self._complete else UNKNOWN

    def _name(self, reply_id: str) -> str:
        owner = "\x00".join((self._key_id, self._role, reply_id))
        return hashlib.sha256(owner.encode("utf-8", "surrogatepass")).hexdigest()

    async def load(self, body: bytes) -> None:
        """Puts the values of the earlier turn into the vault. Before the scan, which must not give
        one of their stand-ins to a new value. In a session it only looks whether there are any."""
        if b'"previous_response_id"' not in body or not settings.KEEP_VALUES_FOR_NEXT_TURN:
            return
        request = await _parsed(body)
        previous = request.get("previous_response_id") if isinstance(request, dict) else None
        if not isinstance(previous, str) or self._key_id == "anonymous":
            return
        try:
            stored = await self._call(self._read, self._name(previous))
            if not stored:
                return
            state = await _parsed(stored)
            if self._in_session:
                self._complete = state["complete"] and not state["token_to_original"]
                return
            self._vault.load_state(state)
            self._vault.own_urls.add(state["own_urls"])
            self._found, self._complete = previous, state["complete"]
        except StorePaused:
            self._store_failed = True
        except Exception as exc:  # noqa: BLE001  # the header and the warning of `scanned` follow
            # Type name only: an error of the store can quote what it was asked.
            logger.warning("The values of an earlier turn could not be read (%s)", type(exc).__name__)

    def scanned(self, body: Any) -> None:
        """Reads the request as it goes out: the id it names, and whether the provider keeps the reply."""
        if not isinstance(body, dict):
            return
        previous = body.get("previous_response_id")
        if previous and previous != self._found and not self._in_session:
            self._complete = False
        if not self._complete and not self._store_failed:
            logger.warning(
                "A request names an earlier reply whose values are not known here. A stand-in of that turn is "
                "not restored. See X-Shield-Previous-Response in the documentation."
            )
        self._keeps = (
            settings.KEEP_VALUES_FOR_NEXT_TURN
            and body.get("store") is not False
            and self._key_id != "anonymous"
            and not self._store_failed
            # Of a session, only that it does not know an earlier turn: the next turn is told too.
            and not (self._in_session and self._complete)
        )

    async def keep(self, reply: Any) -> None:
        """Keeps the mapping under the id of `reply`, a response object. Once: the scan of the request
        is over, so later events of the stream have nothing to add."""
        reply_id = reply.get("id") if isinstance(reply, dict) else None
        if not self._keeps or not isinstance(reply_id, str) or not reply_id:
            return
        self._keeps = False
        try:
            copy = await _written(Vault() if self._in_session else self._vault, self._complete)
            await self._call(self._write, self._name(reply_id), copy)
        except StorePaused:
            pass  # logged once for the pause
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

    async def _call(self, store_call: Callable[..., Awaitable[Any]], *args: Any) -> Any:
        """The answer of the store. StorePaused when it fails, is too slow, or did so a moment ago."""
        global _paused_until
        if time.monotonic() < _paused_until:
            raise StorePaused()
        try:
            return await asyncio.wait_for(store_call(*args), _STORE_WAIT_SECONDS)
        except Exception as exc:  # noqa: BLE001  # the header tells the client
            now = time.monotonic()
            if now >= _paused_until:  # else another request that waited has logged it
                logger.warning(
                    "The store of values for follow-up turns failed (%s). It is not asked for %d seconds, and values "
                    "of earlier turns are not restored without X-Session-ID.",
                    type(exc).__name__,
                    _PAUSE_SECONDS,
                )
            _paused_until = now + _PAUSE_SECONDS
            raise StorePaused() from None

    async def _read(self, name: str) -> Optional[bytes]:
        if self._redis is None:
            return memory_store.read(name, self._key_id)
        key = _REDIS_PREFIX + name
        async with self._redis.pipeline(transaction=False) as pipe:
            pipe.get(key)
            pipe.expire(key, settings.SESSION_TTL_SECONDS)
            stored, _ = await pipe.execute()
        return stored.encode() if stored else None

    async def _write(self, name: str, copy: bytes) -> None:
        if self._redis is None:
            memory_store.put(name, self._key_id, copy)
        else:
            await self._redis.setex(_REDIS_PREFIX + name, settings.SESSION_TTL_SECONDS, copy.decode())
