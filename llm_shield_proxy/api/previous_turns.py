"""Follow-up turns of a conversation that the provider keeps (Responses API, `previous_response_id`).

The client sends only the new question, and the reply can repeat a stand-in of an earlier turn.
With `X-Session-ID` the session vault knows that stand-in. Without it, the proxy keeps a copy of
the mapping of each request under the id of its reply, and a request that names that id starts
with the copy. The new reply's id then holds the old values and the new ones.

A copy belongs to the key and the role that made the request; for anyone else, and for a caller
without a key, there is none. Copies live for NEXT_TURN_VALUES_SECONDS after their last use: in
Redis when REDIS_URL is set, else in this process, at most MAX_SESSION_VAULTS of them and
MEMORY_LIMIT_BYTES in all. In Redis they are encrypted when STORED_VALUES_ENCRYPTION_KEYS is set.

A copy names the copy its turn started with (`earlier`, a hash), so that `Turn.delete` can remove
the turns of one conversation from the last one back.

A turn that held values also leaves a marker, a hash without a value, that outlives its copy
(EXPIRED_TURN_MARKER_SECONDS). A request that names a turn whose marker is there and whose copy is
gone is refused (EXPIRED_TURN_POLICY): the reply could show a stand-in as if it were a real value.

When there is no marker either, the reply says so in a header (UNKNOWN). A store that fails
or is slow counts as not known: a request is never refused for it here, and the store is left
alone for a while, so that not every request waits for it.

A reply that the provider stores can also be fetched later: stored_replies.py reads the same copies. For that
a chat completion with `store: true` leaves one too.

A request with `X-Session-ID` uses its session and nothing else. It gets the header when it names
the reply to a request without one, whose values the session does not have.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import time
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, List, Optional

from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.request_scan import RequestRefused
from llm_shield_proxy.engines.request_walk import request_format
from llm_shield_proxy.engines.scan_cache import state_digest
from llm_shield_proxy.engines.stored_values import Place, warn_unreadable
from llm_shield_proxy.engines.vault import _POOL_BUCKET, Vault, VaultStore

logger = logging.getLogger(__name__)

UNKNOWN = {"X-Shield-Previous-Response": "unknown"}
_REDIS_PREFIX = "vault:reply:v1:"
_REDIS_MARKER_PREFIX = "vault:turn-marker:v1:"
# In an encrypted copy, between it and the name of the copy before it. Base64 has no such character.
_BEFORE_EARLIER = b"|"
_STORE_WAIT_SECONDS = 1.0
# After a failure of the store, no call to it for this long.
_PAUSE_SECONDS = 10.0
# For the copies in the memory of one process. An empty one takes about 4.5 KB.
MEMORY_LIMIT_BYTES = 32 * 1024 * 1024
_SLOT_BYTES = 4608
# For the markers in the memory of one process: at most 12 MiB, at 420 to 720 bytes each.
MAX_MARKERS = 16384
# JSON longer than this is read and written in a worker thread.
_INLINE_BYTES = 64 * 1024

_paused_until = 0.0


class StorePaused(Exception):
    """The store failed, now or a moment ago."""


class Markers(VaultStore):
    """Markers in memory: the places of a VaultStore, all with one empty vault, so that callers share
    its limit as they share that of the sessions. Reading one does not renew it."""

    def __init__(self, max_capacity: int) -> None:
        super().__init__(max_capacity=max_capacity)
        self._empty = Vault()

    def _new_vault(self, session_id: str, virtual_key_id: str) -> Vault:
        return self._empty

    def put(self, name: str, virtual_key_id: str, seconds: int) -> None:
        self.ttl_seconds = seconds
        self.get_vault(name, virtual_key_id)

    def has(self, name: str, virtual_key_id: str) -> bool:
        with self._lock:
            made = self._timestamps.get(f"{virtual_key_id}:{name}")
            return made is not None and time.time() - made <= self.ttl_seconds

    def sweep(self) -> None:
        with self._lock:
            self._evict_expired()


class ReplyCopies(VaultStore):
    """Copies in memory. Each rides on an empty vault of the store, for its count and its lifetime.
    Past `max_bytes` the caller that holds the most bytes loses its least recently used copy. A copy
    larger than that is not kept."""

    def __init__(self, max_bytes: int = MEMORY_LIMIT_BYTES, **limits: Any) -> None:
        super().__init__(**{"ttl_seconds": settings.NEXT_TURN_VALUES_SECONDS, **limits})
        self.max_bytes, self.held_bytes = max_bytes, 0
        self._copies: Dict[str, bytes] = {}
        self._bytes_of: Dict[str, int] = {}  # by caller
        self.markers = Markers(MAX_MARKERS)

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
            self._count_bytes(virtual_key_id, _SLOT_BYTES + len(copy))
            while self.held_bytes > self.max_bytes and self._sessions:
                self._drop(next(iter(self._tenant_keys[self._holds_most_bytes(virtual_key_id)])))

    def read(self, name: str, virtual_key_id: str) -> Optional[bytes]:
        if self.get_existing_vault(name, virtual_key_id) is None:  # this renews its lifetime
            return None
        with self._lock:
            return self._copies.get(f"{virtual_key_id}:{name}")

    def take(self, name: str, virtual_key_id: str) -> Optional[bytes]:
        """Removes a copy and returns it."""
        place = f"{virtual_key_id}:{name}"
        with self._lock:
            copy = self._copies.get(place)
            self._drop(place)
            return copy

    def _evict_expired(self) -> None:
        super()._evict_expired()
        self.markers.sweep()

    def _count_bytes(self, virtual_key_id: str, change: int) -> None:
        self.held_bytes += change
        held = self._bytes_of.pop(virtual_key_id, 0) + change
        if held:
            self._bytes_of[virtual_key_id] = held

    def _holds_most_bytes(self, requester: str) -> str:
        """As _evict_one_for chooses by count: callers without a configured key are one bucket."""
        configured = self._configured_tenants()
        pool = {key_id: held for key_id, held in self._bytes_of.items() if key_id not in configured}
        buckets = {key_id: held for key_id, held in self._bytes_of.items() if key_id in configured}
        if pool:
            buckets[_POOL_BUCKET] = sum(pool.values())
        most = self._largest(buckets, requester if requester in configured else _POOL_BUCKET)
        return (self._largest(pool, requester) if most == _POOL_BUCKET else most) or requester

    def _forget_copy(self, place: str) -> None:
        copy = self._copies.pop(place, None)
        if copy is not None:
            self._count_bytes(self._key_tenant[place], -_SLOT_BYTES - len(copy))

    def _drop(self, vault_key: str) -> None:
        self._forget_copy(vault_key)
        super()._drop(vault_key)


# Apart from the session store, so that these copies never push out a session.
memory_store = ReplyCopies()


def applies_to(path: str) -> bool:
    return request_format(path) in ("openai responses", "openai chat")


def _copy_of(vault: Vault, complete: bool, earlier: Optional[str] = None) -> bytes:
    known = vault.known_values
    found_with = state_digest(known.state) if known.state is not None else ""
    return jsonio.dumps({
        **vault.dump_state(),
        "stored_known": {value: f"{found_with}:{kind}" for value, kind in list(known.values.items())},
        "own_urls": vault.own_urls.entries(),
        "complete": complete,
        "earlier": earlier,
    })


def _is_large(vault: Vault) -> bool:
    """Whether the copy can pass _INLINE_BYTES, by a count that is never too low: a character takes
    at most 6 bytes, a value stands in the copy three times and its stand-in four times, and 128
    bytes per value hold the names of types, the digest and the punctuation."""
    total = 1024 + 6 * sum(map(len, vault.own_urls.entries()))
    for values in (vault.original_to_token, vault.one_way_original_to_token):
        if 128 * len(values) > _INLINE_BYTES:
            return True
        total += sum(128 + 24 * (len(value) + len(token)) for value, token in values.items())
    # Each once more, in quotes and with a comma, in the list of those held as JSON writes them.
    total += sum(3 + 6 * len(value) for value in vault.json_written)
    return total > _INLINE_BYTES


async def _written(vault: Vault, complete: bool, earlier: Optional[str]) -> bytes:
    if _is_large(vault):
        return await asyncio.to_thread(_copy_of, vault, complete, earlier)
    return _copy_of(vault, complete, earlier)


def _refusal() -> RequestRefused:
    message = (
        "The proxy no longer has the real values of the reply named in previous_response_id, so the answer could show "
        "made-up values as if they were real. Nothing was sent to the provider. Start a new conversation: leave out "
        "previous_response_id and send the earlier text again. The proxy usually keeps these values for "
        f"{settings.NEXT_TURN_VALUES_SECONDS} seconds after their last use, and less when its store is full or fails. Its "
        "operator can raise NEXT_TURN_VALUES_SECONDS, give the store more room (REDIS_URL), or set "
        "EXPIRED_TURN_POLICY=answer to have such requests answered."
    )
    return RequestRefused(400, {"error": {
        "message": message, "type": "invalid_request_error", "param": "previous_response_id", "code": "earlier_turn_expired",
    }})  # fmt: skip


async def _off_loop_if_large(work: Callable[..., Any], data: bytes, *args: Any) -> Any:
    return work(data, *args) if len(data) <= _INLINE_BYTES else await asyncio.to_thread(work, data, *args)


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
        self._expired = False
        self._store_failed = False
        self._is_chat = False

    @property
    def headers(self) -> Dict[str, str]:
        """For the reply: UNKNOWN when it can hold a stand-in that this proxy cannot restore."""
        return {} if self._complete else UNKNOWN

    async def load_reply(self, reply_id: str) -> bool:
        """Puts the values of the reply `reply_id` into the vault, to show that reply again. Whether they are known."""
        await self.load(jsonio.dumps({"previous_response_id": reply_id}))
        return self._found is not None

    def _name(self, reply_id: str) -> str:
        owner = "\x00".join((self._key_id, self._role, reply_id))
        return hashlib.sha256(owner.encode("utf-8", "surrogatepass")).hexdigest()

    def _marker_name(self, reply_id: str) -> str:
        """Under SHIELD_ENCRYPTION_KEY when there is one, so the store alone does not confirm a guessed id."""
        key = (settings.SHIELD_ENCRYPTION_KEY or "").encode("utf-8")
        return hmac.new(key, f"turn-marker:{self._name(reply_id)}".encode(), hashlib.sha256).hexdigest()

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
            name = self._name(previous)
            raw = await self._call(self._read, name)
            stored = await _off_loop_if_large(self._opened, raw, name) if raw else None
            if not stored:
                self._expired = await self._call(self._marked, self._marker_name(previous))
                self._complete = not self._expired
                return
            state = await _parsed(stored)
            if self._in_session:
                self._complete = state["complete"] and not state["token_to_original"]
            else:
                self._vault.load_state(state)
                self._vault.own_urls.add(state["own_urls"])
                self._found, self._complete = previous, state["complete"]
            if self._redis is not None:  # in a session too: reading the copy made it live longer
                await self._encrypt_again(name, raw, stored, state.get("earlier"))
        except StorePaused:
            self._store_failed = True
        except Exception as exc:  # noqa: BLE001  # the header and the warning of `scanned` follow
            # Type name only: an error of the store can quote what it was asked.
            logger.warning("The values of an earlier turn could not be read (%s)", type(exc).__name__)

    def scanned(self, body: Any, path: str = "") -> Optional[RequestRefused]:
        """Reads the request as it goes out: the id it names, and whether the provider keeps the reply.
        A refusal when the values of the earlier turn were known here and are gone. Not for a route
        that answers with a count, which cannot show a stand-in."""
        if self._expired and settings.EXPIRED_TURN_POLICY == "refuse" and not path.rstrip("/").endswith("/input_tokens"):
            logger.warning(
                "Refused a request that names an earlier reply whose values are no longer kept. "
                "See EXPIRED_TURN_POLICY in the documentation."
            )
            return _refusal()
        if not isinstance(body, dict):
            return None
        if request_format(path) == "openai chat":
            # Each request sends its whole conversation. A copy only helps when the provider stores the reply.
            self._keeps = (
                settings.KEEP_VALUES_FOR_NEXT_TURN
                and body.get("store") is True
                and self._key_id != "anonymous"
                and not self._in_session
            )
            self._is_chat = True
            return None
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
        return None

    async def keep(self, reply: Any) -> None:
        """Keeps the mapping under the id of `reply`, a response object. Once: the scan of the request
        is over, so later events of the stream have nothing to add."""
        reply_id = reply.get("id") if isinstance(reply, dict) else None
        if not self._keeps or not isinstance(reply_id, str) or not reply_id:
            return
        self._keeps = False
        try:
            if self._vault.token_to_original and not self._in_session:
                await self._call(self._mark, self._marker_name(reply_id))
            earlier = self._name(self._found) if self._found else None
            copy = await _written(Vault() if self._in_session else self._vault, self._complete, earlier)
            name = self._name(reply_id)
            await self._call(self._write, name, await _off_loop_if_large(self._sealed, copy, name, earlier))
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
                    if line.startswith(b"data:") and (self._is_chat or b'"response"' in line):
                        event = await _parsed(line[5:])
                        if isinstance(event, dict):
                            await self.keep(event if self._is_chat else event.get("response"))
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
            pipe.expire(key, settings.NEXT_TURN_VALUES_SECONDS)
            stored, _ = await pipe.execute()
        return stored.encode() if stored else None

    def _place(self, name: str) -> Place:
        return Place(_REDIS_PREFIX + name)

    def _sealed(self, copy: bytes, name: str, earlier: Optional[str]) -> bytes:
        """`copy` as it is stored. Encrypted, the name of the copy before it stands behind it, for `delete`."""
        place = self._place(name)
        if self._redis is None or place.keys.writes is None:
            return copy
        return place.seal(copy.decode(), earlier or "").encode() + _BEFORE_EARLIER + (earlier or "").encode()

    def _opened(self, stored: bytes, name: str) -> Optional[bytes]:
        """The copy, or None when it cannot be decrypted: then its turn counts as one that is gone."""
        if self._redis is None or stored.startswith(b"{"):
            return stored
        encrypted, _, earlier = stored.decode().partition(_BEFORE_EARLIER.decode())
        copy = self._place(name).open(encrypted, earlier)
        if copy is None or copy is encrypted:
            warn_unreadable()
            return None
        return copy.encode()

    async def _encrypt_again(self, name: str, stored: bytes, copy: bytes, earlier: Optional[str]) -> None:
        """Writes a copy that is in clear text, or under an older key, again under the key that encrypts."""
        if not self._place(name).is_current(stored.decode()):
            await self._call(self._replace, name, await _off_loop_if_large(self._sealed, copy, name, earlier))

    async def _replace(self, name: str, copy: bytes) -> None:
        """Only while there is one, so that a copy deleted meanwhile does not come back."""
        await self._redis.set(_REDIS_PREFIX + name, copy.decode(), xx=True, ex=settings.NEXT_TURN_VALUES_SECONDS)

    async def _write(self, name: str, copy: bytes) -> None:
        if self._redis is None:
            memory_store.put(name, self._key_id, copy)
        else:
            await self._redis.setex(_REDIS_PREFIX + name, settings.NEXT_TURN_VALUES_SECONDS, copy.decode())

    async def _take(self, name: str) -> bool:
        """Removes a copy. Whether there was one."""
        if self._redis is None:
            return bool(memory_store.take(name, self._key_id))
        return bool(await self._redis.delete(_REDIS_PREFIX + name))

    async def delete(self, reply_id: str) -> int:
        """Removes the copy under `reply_id` and those of the turns before it. How many there were.
        StorePaused when the store fails: the oldest goes first, so asking again finds the rest. The
        markers stay: a request that names a deleted turn is refused, as after its time is up."""
        names: List[str] = []
        name: Any = self._name(reply_id)
        while isinstance(name, str) and name not in names:
            stored = await self._call(self._read, name)
            if stored is None:
                break
            names.append(name)
            if not stored.startswith(b"{"):
                # Encrypted. This part is in clear, so a conversation is followed also without its key.
                name = stored.partition(_BEFORE_EARLIER)[2].decode() or None
                continue
            state = await _parsed(stored)
            name = state.get("earlier") if isinstance(state, dict) else None
        count = 0
        for name in reversed(names):
            count += await self._call(self._take, name)
        return count

    async def _marked(self, name: str) -> bool:
        if self._redis is None:
            return memory_store.markers.has(name, self._key_id)
        return bool(await self._redis.get(_REDIS_MARKER_PREFIX + name))

    async def _mark(self, name: str) -> None:
        seconds = max(settings.EXPIRED_TURN_MARKER_SECONDS, settings.NEXT_TURN_VALUES_SECONDS)
        if self._redis is None:
            memory_store.markers.put(name, self._key_id, seconds)
        else:
            await self._redis.setex(_REDIS_MARKER_PREFIX + name, seconds, "1")
