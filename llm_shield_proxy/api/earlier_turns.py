"""The earlier turns of a chat go to the provider as they went out before.

A chat is sent whole on every turn. When something in it changes, every provider's prompt cache starts
again, and Claude's API refuses the request: it signs its thinking, a signed block must come back with
the text it was written with, and for the newer models so must all that stands before the block.

**What was sent.** For each request that reached the provider the proxy remembers a hash of each message as it went out. When a
later message gives a value away that an earlier one holds ("the token is abcd1234"), the value is
replaced from there on, and a message that went out before stays as it was sent (engines/sent_turns).

**The provider's own thinking.** The client does not hold the text the provider signed: values are
restored in it, and a value the model made up looks like a personal one when the block comes back. So
the proxy remembers, for each signed block it passed on, in which places the client's text differs from
the provider's, and undoes that in the scanned request. The same for text in front of a later signed
block of one reply. Only text that is known to come from the provider's own reply goes back unscanned.
A block with other text, or one that is not known here (any more), is scanned like all other text.

**When it is not known.** After a restart, in a resumed agent session or on another process without Redis,
an earlier message can read otherwise. When the provider then refuses the thinking of a request, the
request is sent once more without it, as Anthropic's documentation says, and the blocks it refused are
left out of the later turns.

Nothing here holds a text or a real value: hashes, under SHIELD_ENCRYPTION_KEY when there is one, and
places with what the provider had written there, which is a stand-in or a part of one. With
ENABLE_RESPONSE_PII_REDACTION that can be a value the model wrote itself, and then it stays in this
process. Entries live for NEXT_TURN_VALUES_SECONDS after their last use: in Redis when REDIS_URL is set,
else in this process, at most MEMORY_LIMIT_BYTES in all.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import re
import threading
import time
from collections import OrderedDict
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, Iterator, List, Optional, Set, Tuple, TypeVar

import httpx

from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import sent_turns

logger = logging.getLogger(__name__)
_T = TypeVar("_T")

_REDIS_PREFIX = "vault:turns:v1:"
_STORE_WAIT_SECONDS = 1.0
# After a failure of the store, no call to it for this long.
_PAUSE_SECONDS = 10.0
MEMORY_LIMIT_BYTES = 32 * 1024 * 1024
# What an entry takes in memory beside its content.
_SLOT_BYTES = 400
_MAX_ENTRY_BYTES = 64 * 1024
# More text than this in the blocks of one reply is not remembered.
_MAX_REPLY_CHARS = 16 * 1024 * 1024
# Text longer than this is compared in a worker thread.
_INLINE_CHARS = 64 * 1024
# Two texts are in step again where this many characters are the same, at most so far on.
_ANCHOR = 12
_WINDOW = 4096

Place = Tuple[Dict[str, Any], str]  # an object, and the field of it that holds the text
Run = Tuple[str, List[Place]]  # a signature, and the texts it covers: the last one is the thinking
Edit = Tuple[int, int, str]  # a place in the client's text, its length there, the provider's text

# What a refusal says when a signed block, or what stands before it, is not as it was.
_REFUSED_THINKING = re.compile(rb"thinking`? blocks?\b|signature")

_paused_until = 0.0


class Entries:
    """Entries in the memory of one process. Past the limit, the caller that holds the most loses its
    least recently used one."""

    def __init__(self, max_bytes: int = MEMORY_LIMIT_BYTES) -> None:
        self.max_bytes, self.held_bytes = max_bytes, 0
        self._lock = threading.Lock()
        self._of: Dict[str, "OrderedDict[bytes, Tuple[float, bytes]]"] = {}
        self._bytes_of: Dict[str, int] = {}

    def put(self, caller: str, name: bytes, entry: bytes) -> None:
        with self._lock:
            self._drop(caller, name)
            self._of.setdefault(caller, OrderedDict())[name] = (time.monotonic(), entry)
            self._count(caller, _SLOT_BYTES + len(entry))
            while self.held_bytes > self.max_bytes:
                most = max(self._bytes_of, key=self._bytes_of.__getitem__)
                self._drop(most, next(iter(self._of[most])))

    def get(self, caller: str, name: bytes) -> Optional[bytes]:
        with self._lock:
            now = time.monotonic()
            held = self._of.get(caller)
            # The oldest come first, so those whose time is up are at the start.
            while held:
                oldest = next(iter(held))
                if now - held[oldest][0] <= settings.NEXT_TURN_VALUES_SECONDS:
                    break
                self._drop(caller, oldest)
            if not held or name not in held:
                return None
            _, entry = held.pop(name)
            held[name] = (now, entry)
            return entry

    def clear(self) -> None:
        with self._lock:
            self._of.clear()
            self._bytes_of.clear()
            self.held_bytes = 0

    def _count(self, caller: str, change: int) -> None:
        self.held_bytes += change
        self._bytes_of[caller] = self._bytes_of.get(caller, 0) + change

    def _drop(self, caller: str, name: bytes) -> None:
        held = self._of.get(caller)
        if held is None or name not in held:
            return
        _, entry = held.pop(name)
        self._count(caller, -_SLOT_BYTES - len(entry))
        if not held:
            del self._of[caller], self._bytes_of[caller]


memory = Entries()


def _same_length(one: str, start: int, other: str, begin: int) -> int:
    """How many characters are the same from these places on."""
    same, step = 0, 4096
    while step:
        piece = one[start + same : start + same + step]
        if len(piece) == step and piece == other[begin + same : begin + same + step]:
            same += step
        else:
            step //= 2
    return same


def differences(client: str, provider: str) -> Optional[List[Edit]]:
    """What turns the client's text into the provider's. None when the two have too little in common."""
    edits: List[Edit] = []
    at = there = 0
    while True:
        same = _same_length(client, at, provider, there)
        at, there = at + same, there + same
        if at == len(client) and there == len(provider):
            return edits
        # In step again after the fewest characters, counted in both texts.
        best, ahead, found = 2 * _WINDOW, len(provider) - there, len(client)
        step = 0
        while step < best and there + step + _ANCHOR <= len(provider):
            place = client.find(provider[there + step : there + step + _ANCHOR], at, at + best - step + _ANCHOR)
            if place >= 0 and step + place - at < best:
                best, ahead, found = step + place - at, step, place
            step += 1
        # With no common text ahead this is the rest: a value at the end of the text.
        if ahead > _WINDOW:
            return None
        edits.append((at, found - at, provider[there : there + ahead]))
        at, there = found, there + ahead


def _undone(client: str, edits: List[Edit]) -> str:
    parts: List[str] = []
    at = 0
    for start, length, piece in edits:
        parts += (client[at:start], piece)
        at = start + length
    return "".join((*parts, client[at:]))


def _signed(node: Any) -> Optional[Tuple[str, Place]]:
    """The signature and the text of a thinking block: of the Messages API (also on Bedrock and Vertex),
    of Bedrock Converse, or of an OpenAI-shaped message (`reasoning_details`, `thinking_blocks`)."""
    if not isinstance(node, dict):
        return None
    reasoning = node.get("reasoningContent")
    if isinstance(reasoning, dict):
        node = reasoning.get("reasoningText")
        if not isinstance(node, dict):
            return None
        field = "text"
    elif node.get("type") == "thinking":
        field = "thinking"
    elif node.get("type") == "reasoning.text":
        field = "text"
    else:
        return None
    signature, text = node.get("signature"), node.get(field)
    return (signature, (node, field)) if isinstance(signature, str) and signature and isinstance(text, str) else None


def signed_runs(root: Any) -> Iterator[Run]:
    """Every signed block under `root` in its order, each with the text blocks since the one before it."""
    waiting = [root]
    while waiting:
        node = waiting.pop()
        if isinstance(node, list):
            before: List[Place] = []
            inner: List[Any] = []
            for item in node:
                signed = _signed(item)
                if signed:
                    yield signed[0], [*before, signed[1]]
                    before = []
                elif isinstance(item, dict) and isinstance(item.get("text"), str) and item.get("type", "text") == "text":
                    before.append((item, "text"))
                elif isinstance(item, (dict, list)):
                    inner.append(item)
            waiting.extend(reversed(inner))
        elif isinstance(node, dict):
            waiting.extend(reversed([value for value in node.values() if isinstance(value, (dict, list))]))


class _StreamedBlocks:
    """Reads the signed blocks out of the events of a stream, as they pass."""

    def __init__(self) -> None:
        self.texts: Dict[str, List[str]] = {}  # by signature, as a Run
        self._rest = b""
        self._size = 0
        self._before: List[str] = []
        self._open: Dict[Any, Dict[str, Any]] = {}
        self._given_up = False

    def read(self, piece: bytes) -> List[str]:
        """The signatures whose texts are complete with this piece."""
        if self._given_up:
            return []
        *lines, self._rest = (self._rest + piece).split(b"\n")
        complete: List[str] = []
        for line in lines:
            if not line.startswith(b"data:"):
                continue
            if b"content_block" in line or b'"message_start"' in line:
                self._messages_event(self._parsed(line), complete)
            elif b'"reasoning_details"' in line or b'"thinking_blocks"' in line:
                self._chat_chunk(self._parsed(line))
            if self._open and (b'"finish_reason"' in line or line[5:].strip() == b"[DONE]"):
                self._chat_end(complete)
        if self._size > _MAX_REPLY_CHARS or len(self._rest) > settings.MAX_SSE_LINE_LENGTH:
            self._given_up = True
            self.texts.clear()
        return complete

    def end(self) -> List[str]:
        complete: List[str] = []
        self._chat_end(complete)
        return complete

    @staticmethod
    def _parsed(line: bytes) -> Dict[str, Any]:
        try:
            event = jsonio.loads(line[5:])
        except ValueError:
            return {}
        return event if isinstance(event, dict) else {}

    def _add(self, block: Dict[str, Any], text: Any, signature: Any) -> None:
        if isinstance(text, str):
            block["text"].append(text)
            self._size += len(text)
        if isinstance(signature, str) and signature:
            block["signature"] = signature

    def _close(self, block: Dict[str, Any], complete: List[str]) -> None:
        text = "".join(block["text"])
        if block["signature"]:
            self.texts[block["signature"]] = [*self._before, text]
            self._before = []
            complete.append(block["signature"])
        elif block["kind"] == "text":
            self._before.append(text)

    def _messages_event(self, event: Dict[str, Any], complete: List[str]) -> None:
        kind, index = event.get("type"), event.get("index")
        if kind == "message_start":
            self._before, self._open = [], {}
        elif kind == "content_block_start" and isinstance(event.get("content_block"), dict):
            start = event["content_block"]
            if start.get("type") in ("text", "thinking"):
                block = self._open[index] = {"kind": start["type"], "text": [], "signature": ""}
                self._add(block, start.get(start["type"]), start.get("signature"))
        elif kind == "content_block_delta" and isinstance(event.get("delta"), dict):
            block, delta = self._open.get(index), event["delta"]
            if block is not None:
                self._add(block, delta.get(block["kind"]), delta.get("signature"))
        elif kind == "content_block_stop" and index in self._open:
            self._close(self._open.pop(index), complete)

    def _chat_chunk(self, chunk: Dict[str, Any]) -> None:
        for choice in chunk.get("choices") or ():
            delta = choice.get("delta") if isinstance(choice, dict) else None
            if not isinstance(delta, dict):
                continue
            for name, field in (("reasoning_details", "text"), ("thinking_blocks", "thinking")):
                for position, entry in enumerate(delta.get(name) or ()):
                    if not isinstance(entry, dict) or entry.get("type") not in ("reasoning.text", "thinking"):
                        continue
                    place = (choice.get("index"), name, entry.get("index", position))
                    block = self._open.setdefault(place, {"kind": name, "text": [], "signature": ""})
                    self._add(block, entry.get(field), entry.get("signature"))

    def _chat_end(self, complete: List[str]) -> None:
        for place, block in self._open.items():
            if isinstance(place, tuple) and block["signature"]:
                self.texts[block["signature"]] = ["".join(block["text"])]
                complete.append(block["signature"])


class Chat:
    """One request and its reply."""

    def __init__(self, session_store: Any, caller: str, new_stand_ins: bool = False) -> None:
        """`caller`: who sends to which provider, since what one provider has seen is new to another.
        `new_stand_ins`: each request gives its values other stand-ins (STATELESS_CRYPTO), so no message
        reads as it did before."""
        self._new_stand_ins = new_stand_ins
        self._redis = getattr(session_store, "async_client", None)
        self._caller = caller
        self._key = (settings.SHIELD_ENCRYPTION_KEY or "").encode("utf-8")
        self._provider = _StreamedBlocks()
        self._sent: Any = None  # the body as the client sent it
        self._as_sent: List[str] = []  # hashes of it (_hashes)
        self._ends: List[int] = []
        self._scan_changed = False
        self._request: Dict[bytes, bytes] = {}  # what to remember of it once it is sent
        self._left_out: List[str] = []  # the signatures of blocks the provider refused

    async def look_up(self, body: bytes) -> None:
        """Before the scan: which messages of `body` went out before, for the scan (sent_turns.current)."""
        sent_turns.current.set(None)
        try:
            self._sent = sent = await _run(len(body), jsonio.loads, body)
            name = sent_turns.name_of_list(sent)
            if name is None or not sent[name] or self._new_stand_ins:
                return
            self._as_sent = await _run(len(body), _hashes, sent[name])
            # An earlier request ended before a message of the model.
            places = [n for n in range(1, len(sent[name]) + 1) if n == len(sent[name]) or _is_the_models(sent[name][n])]
            names = {self._name("request", self._as_sent[number]): number for number in places}
            found = {names[name]: jsonio.loads(entry) for name, entry in (await self._read(list(names))).items()}
            if not found:
                return
            self._ends = sorted(found)
            others = found[self._ends[-1]]["others"]
            sent_turns.current.set(sent_turns.SentTurns(
                self._ends,
                {int(number): digest for entry in found.values() for number, digest in entry["messages"].items()},
                {key: digest for key, (was, digest) in others.items() if key in sent and self._digest(sent[key]) == was},
                self._digest,
            ))  # fmt: skip
        except ValueError:
            return  # the scan answers a body that is not JSON
        except Exception as exc:  # noqa: BLE001  # the request is then scanned as if it were the first
            logger.warning("Earlier turns of a chat could not be looked up (%s)", type(exc).__name__)

    async def scanned(self, body: bytes, scanned: Any) -> None:
        """After the scan: notes how the messages go out (sending), and gives the signed blocks of `scanned`
        the provider's text again."""
        sent_turns.current.set(None)
        try:
            self._scan_changed = self._sent != scanned
            if self._as_sent:
                await self._remember_request(len(body), scanned)
            if b'"signature"' in body:
                await self._put_back(len(body), scanned)
        except Exception as exc:  # noqa: BLE001  # the scanned text then goes out
            logger.warning("Earlier turns of a chat could not be compared with what was sent (%s)", type(exc).__name__)

    async def _remember_request(self, size: int, scanned: Any) -> None:
        name = sent_turns.name_of_list(self._sent)
        if name is None or sent_turns.name_of_list(scanned) != name or len(scanned[name]) != len(self._sent[name]):
            return
        number = len(scanned[name])
        first = max((end for end in self._ends if end < number), default=0)
        entry = await _run(size, lambda: {
            "messages": {at: self._digest(scanned[name][at]) for at in range(first, number)},
            "others": {
                key: (self._digest(self._sent[key]), self._digest(value))
                for key, value in scanned.items()
                if key != name and isinstance(value, (str, dict, list)) and key in self._sent
            },
        })  # fmt: skip
        self._request = {self._name("request", self._as_sent[number]): jsonio.dumps(entry)}

    async def sending(self, answer: Awaitable[_T]) -> _T:
        """`answer`, which sends the request. Its messages count as sent, unless the provider was not reached:
        a value that only the next request gives away is then replaced in them too."""
        reached = True
        try:
            return await answer
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout):
            reached = False
            raise
        finally:
            if reached and self._request:
                request, self._request = self._request, {}
                try:
                    await self._write(request)
                except Exception as exc:  # noqa: BLE001  # the next request is then scanned as if it were the first
                    logger.warning("The messages sent could not be remembered (%s)", type(exc).__name__)

    async def _put_back(self, size: int, scanned: Any) -> None:
        sent_runs, scanned_runs = await _run(size, _all_runs, self._sent), await _run(size, _all_runs, scanned)
        if [_shape(run) for run in sent_runs] != [_shape(run) for run in scanned_runs]:
            return
        refused = {self._name("refused", signature): signature for signature, _ in sent_runs}
        pairs = [
            (self._name(signature, node[field]), node[field], place)
            for (signature, places), (_, scanned_places) in zip(sent_runs, scanned_runs)
            for (node, field), place in zip(places, scanned_places)
        ]
        entries = await self._read(list({*refused, *(name for name, _, _ in pairs)}))
        for name, text, (node, field) in pairs:
            if name in entries:
                node[field] = _undone(text, jsonio.loads(entries[name]))
        _leave_out(scanned, {signature for name, signature in refused.items() if name in entries})

    def without_refused_thinking(self, error: Optional[bytes], body: bytes) -> Optional[bytes]:
        """`body` without thinking, when that is what the provider's `error` is about and the proxy can be
        the cause: it replaced something in the request. Once for each request, else None."""
        if self._left_out or not self._scan_changed or b'"signature"' not in body:
            return None
        if not _REFUSED_THINKING.search(error or b""):
            return None
        shorter = jsonio.loads(body)
        self._left_out = _leave_out(shorter)
        if not self._left_out:
            return None
        logger.info("The provider refused earlier thinking. The request is sent again without it.")
        return jsonio.dumps(shorter)

    async def keep(self, upstream_body: bytes, reply: Any) -> None:
        """Remembers the signed blocks of a whole reply, as the provider wrote it and as the client gets it."""
        await self._answered()
        if b'"signature"' not in upstream_body:
            return
        try:
            provider = await _run(len(upstream_body), jsonio.loads, upstream_body)
            wrote = {signature: [node[field] for node, field in places] for signature, places in signed_runs(provider)}
            got = {signature: [node[field] for node, field in places] for signature, places in signed_runs(reply)}
            await self._remember([(signature, texts, wrote.get(signature)) for signature, texts in got.items()])
        except Exception as exc:  # noqa: BLE001  # the client still gets its reply
            logger.warning("Signed thinking could not be remembered (%s)", type(exc).__name__)

    async def read_provider(self, stream: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        """`stream` unchanged: the provider's events."""
        async for piece in stream:
            self._provider.read(piece)
            yield piece
        self._provider.end()

    async def read_client(self, stream: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        """`stream` unchanged: the events the client gets. A block is remembered before its last event
        goes on, so a client that has the block can send it back."""
        await self._answered()
        client = _StreamedBlocks()
        async for piece in stream:
            await self._keep_streamed(client, client.read(piece))
            yield piece
        await self._keep_streamed(client, client.end())

    async def _answered(self) -> None:
        """The provider took the request: what was left out of it is left out from now on."""
        try:
            await self._write({self._name("refused", signature): b"1" for signature in self._left_out})
        except Exception as exc:  # noqa: BLE001  # the next turn is then refused once more
            logger.warning("Refused thinking could not be remembered (%s)", type(exc).__name__)

    async def _keep_streamed(self, client: _StreamedBlocks, complete: List[str]) -> None:
        if not complete:
            return
        try:
            await self._remember([(name, client.texts.get(name), self._provider.texts.get(name)) for name in complete])
        except Exception as exc:  # noqa: BLE001
            logger.warning("Signed thinking could not be remembered (%s)", type(exc).__name__)

    def _name(self, kind: str, text: str) -> bytes:
        parts = (self._caller, kind, text)
        return hmac.new(self._key, "\x00".join(parts).encode("utf-8", "surrogatepass"), hashlib.sha256).digest()

    def _digest(self, node: Any) -> str:
        return self._name("sent", hashlib.sha256(jsonio.dumps(_compared(node))).hexdigest()).hex()[:24]

    async def _remember(self, blocks: List[Tuple[str, Optional[List[str]], Optional[List[str]]]]) -> None:
        entries: Dict[bytes, bytes] = {}
        for signature, got, wrote in blocks:
            if not got or not wrote or len(got) != len(wrote):
                continue
            for client_text, provider_text in zip(got, wrote):
                edits = await _run(len(client_text), differences, client_text, provider_text)
                if edits is None:
                    continue
                entry = jsonio.dumps(edits)
                if len(entry) <= _MAX_ENTRY_BYTES:
                    entries[self._name(signature, client_text)] = entry
        await self._write(entries, here=settings.ENABLE_RESPONSE_PII_REDACTION)

    async def _write(self, entries: Dict[bytes, bytes], here: bool = False) -> None:
        if self._redis is None or here:
            for name, entry in entries.items():
                memory.put(self._caller, name, entry)
        elif entries:
            async with self._redis.pipeline(transaction=False) as pipe:
                for name, entry in entries.items():
                    pipe.setex(_REDIS_PREFIX + name.hex(), settings.NEXT_TURN_VALUES_SECONDS, entry.decode())
                await self._answer(pipe.execute())

    async def _read(self, names: List[bytes]) -> Dict[bytes, bytes]:
        found = {name: entry for name in names if (entry := memory.get(self._caller, name)) is not None}
        missing = [name for name in names if name not in found]
        if self._redis is None or not missing:
            return found
        async with self._redis.pipeline(transaction=False) as pipe:
            for name in missing:
                pipe.get(_REDIS_PREFIX + name.hex())
                pipe.expire(_REDIS_PREFIX + name.hex(), settings.NEXT_TURN_VALUES_SECONDS)
            answers = await self._answer(pipe.execute())
        for name, entry in zip(missing, (answers or ())[::2]):
            if entry:
                found[name] = entry.encode()
        return found

    async def _answer(self, call: Any) -> Any:
        """The answer of the store, or None when it fails, is too slow, or did so a moment ago."""
        global _paused_until
        if time.monotonic() < _paused_until:
            call.close()
            return None
        try:
            return await asyncio.wait_for(call, _STORE_WAIT_SECONDS)
        except Exception as exc:  # noqa: BLE001
            _paused_until = time.monotonic() + _PAUSE_SECONDS
            logger.warning(
                "The store of earlier turns failed (%s). It is not asked for %d seconds.", type(exc).__name__, _PAUSE_SECONDS
            )
            return None


async def _run(size: int, work: Callable[..., Any], *args: Any) -> Any:
    """`work`, in a worker thread when there is much of it."""
    return work(*args) if size <= _INLINE_CHARS else await asyncio.to_thread(work, *args)


def _all_runs(root: Any) -> List[Run]:
    return list(signed_runs(root))


def _shape(run: Run) -> Tuple[str, int]:
    return run[0], len(run[1])


def _is_thinking(block: Any) -> bool:
    return isinstance(block, dict) and (block.get("type") in ("thinking", "redacted_thinking") or "reasoningContent" in block)


def _compared(node: Any) -> Any:
    """`node` without what the provider does not compare: thinking, and where to cache."""
    if isinstance(node, dict):
        return {name: _compared(value) for name, value in node.items() if name != "cache_control"}
    if isinstance(node, list):
        return [_compared(value) for value in node if not _is_thinking(value)]
    return node


def _is_the_models(item: Any) -> bool:
    """A message of the model: with its role, or an item of a Responses reply, such as a tool call."""
    if not isinstance(item, dict):
        return False
    kind = item.get("type")
    return item.get("role") in ("assistant", "model") or (
        isinstance(kind, str) and (kind == "reasoning" or kind.endswith("_call"))
    )


def _hashes(messages: List[Any]) -> List[str]:
    """For each number of messages from none to all of them, a hash of so many."""
    so_far = hashlib.sha256()
    hashes = [so_far.hexdigest()]
    for message in messages:
        so_far.update(jsonio.dumps(_compared(message)))
        hashes.append(so_far.hexdigest())
    return hashes


def _leave_out(body: Any, refused: Optional[Set[str]] = None) -> List[str]:
    """Takes thinking out of the messages of `body`: all of it, or the oldest up to the last block with a
    signature in `refused`. The signatures of what was taken out."""
    messages = body.get("messages") if isinstance(body, dict) else None
    places = [
        (message, place, block)
        for message in (messages if isinstance(messages, list) else ())
        if isinstance(message, dict) and message.get("role") == "assistant" and isinstance(message.get("content"), list)
        for place, block in enumerate(message["content"])
        if _is_thinking(block)
    ]
    signatures = [signed[0] if (signed := _signed(block)) else "" for _, _, block in places]
    if refused is not None:
        last = max((number for number, signature in enumerate(signatures) if signature in refused), default=-1)
        # Blocks that follow each other go together.
        while -1 < last < len(places) - 1 and places[last + 1][0] is places[last][0] and places[last + 1][1] == places[last][1] + 1:
            last += 1
        places, signatures = places[: last + 1], signatures[: last + 1]
    gone = {id(block) for _, _, block in places}
    shorter = {id(message): [block for block in message["content"] if id(block) not in gone] for message, _, _ in places}
    if not all(shorter.values()):
        return []  # a message of thinking alone cannot be sent empty
    for message, _, _ in places:
        message["content"] = shorter[id(message)]
    return [signature for signature in signatures if signature]
