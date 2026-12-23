"""Agent loop circuit breaker for LLM-Shield-Proxy.

Answers 429 when one session sends the same step AGENT_BREAKER_THRESHOLD times in a row,
so an agent stuck in a loop stops spending tokens.

What it keeps, per virtual key and session, and nothing else:

* a keyed digest of the tool calls in the request's last assistant turn,
* a keyed digest of the whole request body,
* how many requests in a row repeated the one before.

It never holds or stores request text. 1.7.3 kept the first 4 KiB of every raw request,
before redaction, in memory and in Redis; this module replaced that. Digests are HMAC-SHA256
under a secret (see `_digest_key`), so a stored digest cannot be checked against guessed
values. Session ids are stored only as a keyed digest too.

A step counts as a repeat when its tool calls are the same as the last tool calls the
session sent, or when the whole body is byte for byte the same as the previous body. A body
that differs anywhere, digits included, is a new step: pagination is not a loop.

On the provider routes the digests are made by the request scan entry
(`engines/request_scan.py`) from the body as the client sent it, before any value is
replaced, and only the digests leave the entry. So two requests that differ only in a
personal value are two steps in every masking mode, as in 1.8.0, even in SCRUB (every value
becomes the same token) or STATELESS_CRYPTO (every token differs). The scan runs first, so a
step the breaker refuses has been scanned too.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from typing import Any, Optional

from cachetools import TTLCache

from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import RedisVaultStore, vault_store

# Redis keys. The format version is in the name, so a record another version wrote is
# never parsed as this one. 1.7.3 wrote `circuit_breaker:<session id>`; those records are
# never read and expire on their own within ten minutes.
REDIS_KEY_PREFIX = "agent_breaker:v2:"
_REDIS_DIGEST_KEY_NAME = REDIS_KEY_PREFIX + "digest-key"
STATE_TTL_SECONDS = 600


class CircuitBreakerTrippedException(Exception):
    """Exception raised when an agent loop is detected."""

    def __init__(self, message: str, consecutive_turns: int):
        super().__init__(message)
        self.consecutive_turns = consecutive_turns


@dataclass
class SessionMetrics:
    """Loop-detection state for one (virtual key, session): digests and a count only."""

    tool_digest: str = ""
    body_digest: str = ""
    consecutive_duplicate_count: int = 0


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


def extract_tool_call_signature_hash(payload: dict, key: Optional[bytes] = None) -> str:
    """A keyed digest of the last assistant turn's tool calls, or '' when it has none."""
    signature = _tool_call_signature(payload)
    if not signature:
        return ""
    return _digest(key or _local_digest_key(), b"tool", signature.encode("utf-8"))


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

    Derived from SHIELD_ENCRYPTION_KEY when it is set. Otherwise one random key is created
    in Redis on first use (SET NX) and read back, so replicas agree without configuration.
    Anyone who can read that Redis can already read the session vaults, which hold the
    values themselves, so keeping the key there gives a Redis reader nothing new.
    """
    global _redis_digest_key
    if settings.SHIELD_ENCRYPTION_KEY:
        return _local_digest_key()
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


def request_digests(payload: dict, key: bytes) -> Optional[tuple[str, str]]:
    """(tool digest, body digest), or None for a body too short to track. CPU only.

    `key` comes from `digest_key()`. Called by the request scan on the body as received.
    """
    try:
        body = jsonio.dumps(payload)
    except (TypeError, ValueError):
        body = json.dumps(payload, default=str).encode("utf-8")
    if len(body) < 50:
        return None
    return extract_tool_call_signature_hash(payload, key), _digest(key, b"body", body)


def _advance(metrics: SessionMetrics, tool_digest: str, body_digest: str) -> None:
    """Counts this step as a repeat or a new step, then remembers it."""
    is_duplicate = bool(tool_digest) and tool_digest == metrics.tool_digest
    if not is_duplicate and metrics.body_digest:
        is_duplicate = body_digest == metrics.body_digest
    metrics.consecutive_duplicate_count = metrics.consecutive_duplicate_count + 1 if is_duplicate else 0
    if tool_digest:
        metrics.tool_digest = tool_digest
    metrics.body_digest = body_digest


def _parse_redis_state(data: Any) -> SessionMetrics:
    """A stored record, or fresh state for anything unreadable. Never raises."""
    if not data:
        return SessionMetrics()
    try:
        stored = json.loads(data)
        count = int(stored.get("count", 0))
        tool_digest = stored.get("tool", "")
        body_digest = stored.get("body", "")
        if not isinstance(tool_digest, str) or not isinstance(body_digest, str) or count < 0:
            return SessionMetrics()
        return SessionMetrics(tool_digest=tool_digest, body_digest=body_digest, consecutive_duplicate_count=count)
    except (ValueError, TypeError, AttributeError):
        return SessionMetrics()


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


async def check_circuit_breaker(session_id: str, payload: dict, virtual_key_id: str = "default") -> None:
    """Records this request's step for (virtual_key_id, session_id) and trips on a loop.

    Raises CircuitBreakerTrippedException when the session has now sent the same step
    AGENT_BREAKER_THRESHOLD times in a row. Does nothing, and keeps nothing, when the
    breaker is switched off (ENABLE_AGENT_BREAKER, globally or for the caller's role).
    """
    if not session_id or not settings.ENABLE_AGENT_BREAKER:
        return
    key = await digest_key()
    digests = await asyncio.get_running_loop().run_in_executor(None, request_digests, payload, key)
    await record_breaker_step(session_id, digests, virtual_key_id, key)


async def record_breaker_step(
    session_id: str, digests: Optional[tuple[str, str]], virtual_key_id: str, key: bytes
) -> None:
    """`check_circuit_breaker` for digests already made with `key` (see `request_digests`).

    `digests` None (a body too short to track) records nothing.
    """
    if not session_id or not settings.ENABLE_AGENT_BREAKER or digests is None:
        return
    client = _redis_client()
    tool_digest, body_digest = digests
    state_id = _state_id(key, virtual_key_id, session_id)

    if client is not None:
        redis_key = REDIS_KEY_PREFIX + state_id
        metrics = _parse_redis_state(await client.get(redis_key))
        _advance(metrics, tool_digest, body_digest)
        record = {"v": 2, "tool": metrics.tool_digest, "body": metrics.body_digest,
                  "count": metrics.consecutive_duplicate_count}
        await client.setex(redis_key, STATE_TTL_SECONDS, json.dumps(record))
    else:
        metrics = circuit_breaker_cache.get(state_id) or SessionMetrics()
        _advance(metrics, tool_digest, body_digest)
        circuit_breaker_cache[state_id] = metrics

    if metrics.consecutive_duplicate_count >= settings.AGENT_BREAKER_THRESHOLD - 1:
        raise CircuitBreakerTrippedException("Agent loop detected", metrics.consecutive_duplicate_count + 1)
