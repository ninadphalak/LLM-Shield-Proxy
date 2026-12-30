"""Agent loop circuit breaker for LLM-Shield-Proxy.

Answers 429 when one session sends the same agent step AGENT_BREAKER_THRESHOLD times in a
row, so an agent stuck in a loop stops spending tokens.

An agent step is a request that carries a tool result, or tool calls in its last assistant
turn. Two steps are the same when their last tool calls are the same (name and arguments),
or, where the body has no OpenAI `tool_calls`, when the whole body is byte for byte the same.

Only an answered step counts. The proxy checks the count when a request arrives and raises it
after the provider's successful answer. So these never count: a retry after a provider error,
a timeout or a cut connection, and a plain chat turn or embedding sent again. Identical calls
in flight at the same time count once: each may only raise the count it saw on arrival by one.

What it keeps, per virtual key and session, and nothing else:

* a keyed digest of the current step,
* a random token of the current run of that step,
* how many times in a row the provider answered it.

A refused request saves nothing. It can only bring the end of the state forward, to
REOPEN_SECONDS after the first refusal, which is what `Retry-After` announces.

It never holds or stores request text. Digests are HMAC-SHA256 under a secret (see
`_local_digest_key`), so a stored digest cannot be checked against guessed values. Session ids
are stored only as a keyed digest too.

On the provider routes the digest is made by the request scan entry
(`engines/request_scan.py`) from the body as the client sent it, before any value is
replaced, and only the digest leaves the entry. So two requests that differ only in a
personal value are two steps in every masking mode, even in SCRUB (every value becomes the
same token) or STATELESS_CRYPTO (every token differs). The scan runs first, so a step the
breaker refuses has been scanned too.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Optional

from cachetools import TTLCache

from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.stored_values import digest_secret
from llm_shield_proxy.engines.vault import RedisVaultStore, vault_store

logger = logging.getLogger("llm_shield")

# Redis keys. The format version is in the name, so a record another version wrote is
# never parsed as this one. Records of older versions are never read and expire on their
# own within ten minutes. The digest key has no expiry, so its name stays the same.
REDIS_KEY_PREFIX = "agent_breaker:v3:"
_REDIS_DIGEST_KEY_NAME = "agent_breaker:v2:digest-key"
STATE_TTL_SECONDS = 600
# A refused step passes again this long after its first refusal (the `Retry-After` value).
REOPEN_SECONDS = 60


class CircuitBreakerTrippedException(Exception):
    """Exception raised when an agent loop is detected."""

    def __init__(self, message: str, consecutive_turns: int):
        super().__init__(message)
        self.consecutive_turns = consecutive_turns


@dataclass
class SessionMetrics:
    """Loop-detection state for one (virtual key, session): a digest, a token and a count."""

    step: str = ""
    run: str = ""
    answered: int = 0
    # In memory only: when a refused step passes again. In Redis the record's expiry says it.
    reopens_at: float = math.inf


@dataclass(frozen=True)
class StepTicket:
    """A forwarded step whose answer is still to come (see `record_step_answered`)."""

    state_id: str
    run: str
    answered: int


# In-memory state when there is no Redis, keyed by `_state_id`.
circuit_breaker_cache: TTLCache[str, SessionMetrics] = TTLCache(maxsize=10000, ttl=STATE_TTL_SECONDS)

_PROCESS_DIGEST_KEY = os.urandom(32)
_redis_digest_key: Optional[bytes] = None


def _tool_call_signature(payload: dict) -> str:
    """The tool calls of the last assistant turn, as one canonical string ('' if none)."""
    signatures = []
    messages = payload.get("messages", [])
    if isinstance(messages, list):
        for msg in reversed(messages):
            if isinstance(msg, dict) and msg.get("role") == "assistant":
                tool_calls = msg.get("tool_calls", [])
                if isinstance(tool_calls, list):
                    for tc in tool_calls:
                        if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                            fn = tc["function"]
                            signatures.append(f"{fn.get('name', '')}:{fn.get('arguments', '')}")
                break
    return "|".join(sorted(signatures))


_TOOL_ITEM_TYPES = ("function_call", "custom_tool_call", "tool_use", "tool_result")
_TOOL_BLOCK_KEYS = ("functionCall", "function_call", "functionResponse", "function_response", "toolUse", "toolResult")


def _is_tool_item(item: dict) -> bool:
    """A tool call or a tool result: a Responses API item, or a Messages, Gemini or Bedrock block."""
    kind = item.get("type")
    if isinstance(kind, str) and (kind in _TOOL_ITEM_TYPES or kind.endswith("_call_output")):
        return True
    return any(item.get(key) for key in _TOOL_BLOCK_KEYS)


def _is_agent_step(payload: dict) -> bool:
    """Whether the request carries a tool result, or tool calls in its last assistant turn."""
    for field in ("messages", "input", "contents"):
        turns = payload.get(field)
        if not isinstance(turns, list):
            continue
        for turn in reversed(turns):
            if not isinstance(turn, dict):
                continue
            role = turn.get("role")
            if role in ("tool", "function") or turn.get("tool_calls") or _is_tool_item(turn):
                return True
            for blocks in (turn.get("content"), turn.get("parts")):
                if isinstance(blocks, list) and any(isinstance(b, dict) and _is_tool_item(b) for b in blocks):
                    return True
            if role in ("assistant", "model"):
                break
    return False


def _digest(key: bytes, label: bytes, data: bytes) -> str:
    return hmac.new(key, label + b"\x00" + data, hashlib.sha256).hexdigest()


def _local_digest_key() -> bytes:
    """The digest key when no Redis is shared: derived from SHIELD_ENCRYPTION_KEY if set."""
    configured = settings.SHIELD_ENCRYPTION_KEY
    if configured:
        return hmac.new(str(configured).encode("utf-8"), b"llm-shield/agent-breaker/v2", hashlib.sha256).digest()
    return _PROCESS_DIGEST_KEY


async def _shared_digest_key(client: Any) -> bytes:
    """The digest key every replica sharing one Redis uses.

    Derived from SHIELD_ENCRYPTION_KEY when it is set, or from the key that encrypts the
    stored values. Otherwise one random key is created in Redis on first use (SET NX) and
    read back, so replicas agree without configuration. Anyone who can read that Redis can
    then read the session vaults too, which hold the values themselves, so keeping the key
    there gives a Redis reader nothing new.
    """
    global _redis_digest_key
    if settings.SHIELD_ENCRYPTION_KEY:
        return _local_digest_key()
    derived = digest_secret("agent-breaker/v1")
    if derived is not None:
        return derived
    if _redis_digest_key is None:
        await client.set(_REDIS_DIGEST_KEY_NAME, os.urandom(32).hex(), nx=True)
        stored = await client.get(_REDIS_DIGEST_KEY_NAME)
        try:
            _redis_digest_key = bytes.fromhex(str(stored))
        except ValueError:
            return _PROCESS_DIGEST_KEY
    return _redis_digest_key


def _state_id(key: bytes, virtual_key_id: str, session_id: str) -> str:
    """Where one (virtual key, session) pair's state lives. The session id is digested."""
    return f"{virtual_key_id}:{_digest(key, b'session', session_id.encode('utf-8'))[:32]}"


def request_step(payload: dict, key: bytes) -> str:
    """The keyed digest of the agent step this request is, or '' when it is none. CPU only.

    `key` comes from `digest_key()`. Called by the request scan on the body as received.
    """
    if not _is_agent_step(payload):
        return ""
    signature = _tool_call_signature(payload)
    if signature:
        return _digest(key, b"tool", signature.encode("utf-8"))
    try:
        body = jsonio.dumps(payload)
    except (TypeError, ValueError):
        body = json.dumps(payload, default=str).encode("utf-8")
    return _digest(key, b"body", body)


def _parse_redis_state(data: Any) -> Optional[SessionMetrics]:
    """A stored record, or None for a missing or unreadable one. Never raises."""
    if not data:
        return None
    try:
        stored = json.loads(data)
        step, run, answered = stored.get("step"), stored.get("run"), int(stored.get("answered", 0))
    except (ValueError, TypeError, AttributeError):
        return None
    if not isinstance(step, str) or not isinstance(run, str) or answered < 0:
        return None
    return SessionMetrics(step=step, run=run, answered=answered)


def breaker_applies(client_bypass_header: Optional[str]) -> bool:
    """Whether the breaker runs for this request, under the request's role settings."""
    if not settings.ENABLE_AGENT_BREAKER:
        return False
    if settings.AGENT_BREAKER_ALLOW_CLIENT_BYPASS and (client_bypass_header or "").strip().lower() == "true":
        return False
    return True


def _redis_client() -> Any:
    vs = vault_store
    return vs.async_client if isinstance(vs, RedisVaultStore) else None


async def digest_key() -> bytes:
    """The key the step digests are made with: shared by every replica on one Redis."""
    client = _redis_client()
    return await _shared_digest_key(client) if client is not None else _local_digest_key()


async def _load_state(client: Any, state_id: str) -> Optional[SessionMetrics]:
    if client is not None:
        return _parse_redis_state(await client.get(REDIS_KEY_PREFIX + state_id))
    state = circuit_breaker_cache.get(state_id)
    return state if state is not None and time.monotonic() < state.reopens_at else None


async def _save_state(client: Any, state_id: str, state: SessionMetrics) -> None:
    if client is not None:
        record = {"v": 3, "step": state.step, "run": state.run, "answered": state.answered}
        await client.setex(REDIS_KEY_PREFIX + state_id, STATE_TTL_SECONDS, json.dumps(record))
    else:
        circuit_breaker_cache[state_id] = state


async def _reopen_soon(client: Any, state_id: str, state: SessionMetrics) -> None:
    """Ends a refused step's state REOPEN_SECONDS from its first refusal. Never later than it was."""
    if client is not None:
        remaining = await client.ttl(REDIS_KEY_PREFIX + state_id)
        if remaining < 0 or remaining > REOPEN_SECONDS:
            await client.expire(REDIS_KEY_PREFIX + state_id, REOPEN_SECONDS)
    else:
        state.reopens_at = min(state.reopens_at, time.monotonic() + REOPEN_SECONDS)


async def record_breaker_step(session_id: str, step: str, virtual_key_id: str, key: bytes) -> Optional[StepTicket]:
    """Checks a request before it is forwarded. `step` comes from `request_step` under `key`.

    Raises CircuitBreakerTrippedException when the provider already answered this step
    AGENT_BREAKER_THRESHOLD - 1 times in a row. Otherwise returns the ticket to give to
    `record_step_answered` after a successful answer, or None when nothing is to be counted.
    Any other request of the session ends the run of the step before it.
    """
    if not session_id or not settings.ENABLE_AGENT_BREAKER:
        return None
    client = _redis_client()
    state_id = _state_id(key, virtual_key_id, session_id)
    if not step:
        if client is not None:
            await client.delete(REDIS_KEY_PREFIX + state_id)
        else:
            circuit_breaker_cache.pop(state_id, None)
        return None

    state = await _load_state(client, state_id)
    if state is None or state.step != step:
        state = SessionMetrics(step=step, run=os.urandom(8).hex())
        await _save_state(client, state_id, state)
    elif state.answered >= max(settings.AGENT_BREAKER_THRESHOLD - 1, 1):
        await _reopen_soon(client, state_id, state)
        raise CircuitBreakerTrippedException("Agent loop detected", state.answered + 1)
    return StepTicket(state_id, state.run, state.answered)


async def record_step_answered(ticket: Optional[StepTicket]) -> None:
    """Counts a forwarded step that the provider answered. Never raises.

    Counts only while the step's run goes on, and only one more than the step saw on
    arrival, so identical calls in flight together count once.
    """
    if ticket is None:
        return
    try:
        client = _redis_client()
        state = await _load_state(client, ticket.state_id)
        if state is None or state.run != ticket.run or state.answered > ticket.answered:
            return
        state.answered = ticket.answered + 1
        await _save_state(client, ticket.state_id, state)
    except Exception as exc:  # noqa: BLE001  # the client has its answer coming; a lost count lets one more step through
        logger.warning("Could not count an answered agent step (%s)", type(exc).__name__)


# Matched against what the proxy sends, whole lines at a time. Text of the model cannot match:
# its line breaks and quotation marks are escaped in JSON.
_STREAM_ERROR = re.compile(
    rb'^(?:event: ?(?:error|response\.failed)|(?:data: ?)?\{ ?"error": ?[{"]|data: ?\{ ?"type": ?"(?:error|response\.failed)")'
    rb'|"finish_reason": ?"error"',
    re.MULTILINE,
)
# One pattern per marker: each starts with fixed text, which `re` finds fast in a large chunk.
_STREAM_ENDS = tuple(
    re.compile(marker)
    for marker in (
        rb'"finish_reason": ?"',
        rb'"finishReason": ?"',
        rb'"done": ?true',
        rb'"type": ?"(?:message_stop|response\.(?:completed|incomplete))"',
    )
)
_DONE_LINE = re.compile(rb"^data: ?\[DONE\]", re.MULTILINE)


class StreamAnswer:
    """Counts a streamed step once the stream says it is complete, unless an error came first.

    A stream cut off without an end marker is not an answer.
    """

    def __init__(self, ticket: Optional[StepTicket], done_line_counts: bool) -> None:
        self._ticket = ticket
        # False where the proxy itself writes `[DONE]`, also after a stream that was cut.
        self._done_line_counts = done_line_counts

    async def sending(self, chunk: bytes) -> None:
        """Called with each chunk before the client gets it: a client may leave right after the end."""
        if self._ticket is None:
            return
        if (b"error" in chunk or b"response.failed" in chunk) and _STREAM_ERROR.search(chunk):
            self._ticket = None
        elif any(end.search(chunk) for end in _STREAM_ENDS) or (
            self._done_line_counts and b"[DONE]" in chunk and _DONE_LINE.search(chunk)
        ):
            ticket, self._ticket = self._ticket, None
            await record_step_answered(ticket)
