from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from typing import TYPE_CHECKING, Any, AsyncGenerator, Collection, Dict, Mapping, Optional, Set, Tuple
from urllib.parse import quote

import httpx

from llm_shield_proxy.core import jsonio
from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.core.policy_file import _names as names_a_role_can_hold
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id
from llm_shield_proxy.security.role_lists import read_string_list

if TYPE_CHECKING:
    import redis.asyncio as redis


class ToolAccessForbiddenException(Exception):
    def __init__(self, tool_name: str):
        self.tool_name = tool_name
        super().__init__(f"Tool access forbidden: {tool_name}")

    def get_rejection_chunk(self) -> bytes:
        return jsonio.dumps(
            {"error": {"type": "permission_denied", "code": "TOOL_ACCESS_FORBIDDEN", "tool": self.tool_name}}
        )



class BoundedLockMap:
    def __init__(self, maxsize=1000):
        self.cache = OrderedDict()
        self.maxsize = maxsize
        self._global_lock = asyncio.Lock()

    async def get_lock(self, key):
        async with self._global_lock:
            if key not in self.cache:
                if len(self.cache) >= self.maxsize:
                    self.cache.popitem(last=False) # Evict oldest
                self.cache[key] = asyncio.Lock()
            self.cache.move_to_end(key)
            return self.cache[key]

class BasePolicyResolver(ABC):
    def __init__(self, shared_state: Optional[Dict[str, Any]] = None):
        if shared_state is None:
            shared_state = {
                "cache": OrderedDict(),
                "cache_lock": asyncio.Lock(),
                "inflight_locks": BoundedLockMap(maxsize=1000),
                "background_tasks": set()
            }
        self._cache = shared_state["cache"]
        self._cache_lock = shared_state["cache_lock"]
        self._inflight_locks = shared_state["inflight_locks"]
        self._background_tasks = shared_state["background_tasks"]
        self._max_cache_size = 1000

    @abstractmethod
    async def resolve_policy(self, virtual_key: str) -> dict:
        """Resolves the RBAC policy for a given virtual key."""
        pass


_DENIAL_SECONDS = 5.0  # how long a denial is kept, and the pause between two tries while the source is down


def _source_did_not_answer(e: Exception) -> bool:
    """No connection, a timeout or a 5xx: nothing was said about the key."""
    if isinstance(e, httpx.HTTPStatusError):
        return e.response.status_code >= 500
    return isinstance(e, httpx.TransportError)


class AbstractCachingPolicyResolver(BasePolicyResolver):
    """Keeps answers in memory. An entry is ``(policy, refresh after, not used after)``, or without
    the third value for a denial, which never becomes too old to use.

    By default the two times are the same: an expired policy is not used, the call waits for the
    source and is denied when the fetch fails. RBAC_MAX_POLICY_AGE_SECONDS above the cache time
    puts them apart: until the second one the old policy is used while it is fetched again."""

    @abstractmethod
    async def _fetch_policy(self, virtual_key: str) -> None:
        """Fetch the policy from the upstream provider and populate the cache."""
        pass

    async def _store(self, virtual_key: str, entry: tuple) -> None:
        async with self._cache_lock:
            if len(self._cache) >= self._max_cache_size and virtual_key not in self._cache:
                self._cache.popitem(last=False)
            self._cache[virtual_key] = entry

    async def _store_policy(self, virtual_key: str, policy: dict) -> None:
        now, ttl = time.time(), settings.RBAC_CACHE_TTL_SECONDS
        await self._store(virtual_key, (policy, now + ttl, now + max(ttl, settings.RBAC_MAX_POLICY_AGE_SECONDS)))

    async def _store_denial(self, virtual_key: str) -> None:
        policy = {"allowed_tools": ["_FAIL_CLOSED_"], "blocked_tools": []}
        await self._store(virtual_key, (policy, time.time() + _DENIAL_SECONDS))

    @staticmethod
    def _may_be_used(entry: tuple) -> bool:
        return len(entry) < 3 or time.time() <= entry[2]

    async def _fetch_failed(self, virtual_key: str, e: Exception, source: str) -> None:
        """Deny, unless the source did not answer and the policy in memory may still be used."""
        async with self._cache_lock:
            entry = self._cache.get(virtual_key)
        kept = entry is not None and len(entry) == 3 and self._may_be_used(entry) and _source_did_not_answer(e)
        details: Dict[str, Any] = {
            "reason": e.reason if isinstance(e, _NoPolicyInAnswer) else f"{source} fetch failed",
            "error_type": type(e).__name__,
        }
        if kept:
            details["last_policy_kept"] = True
        AuditLogger.log_security_event(
            event_type="rbac_fetch_failure",
            severity="WARNING",
            details=details,
            virtual_key_id=get_virtual_key_id(virtual_key)
        )
        if entry is not None and kept:
            await self._store(virtual_key, (entry[0], max(entry[1], time.time() + _DENIAL_SECONDS), entry[2]))
        else:
            await self._store_denial(virtual_key)

    async def _safe_background_fetch(self, virtual_key: str, expired: Optional[tuple] = None) -> None:
        """Fetch the policy. With ``expired``, only when no other task has replaced that entry meanwhile."""
        lock = await self._inflight_locks.get_lock(virtual_key)
        async with lock:
            if expired is not None and self._cache.get(virtual_key) is not expired:
                return
            try:
                await self._fetch_policy(virtual_key)
            except Exception as e:
                AuditLogger.log_security_event(
                    event_type="rbac_background_fetch_critical_failure",
                    severity="CRITICAL",
                    details={"reason": "Background fetch task crashed", "error_type": type(e).__name__},
                    virtual_key_id=get_virtual_key_id(virtual_key)
                )
                await self._store_denial(virtual_key)

    async def resolve_policy(self, virtual_key: str) -> dict:
        async with self._cache_lock:
            entry = self._cache.get(virtual_key)

        if entry is not None and self._may_be_used(entry):
            if time.time() > entry[1]:
                task = asyncio.create_task(self._safe_background_fetch(virtual_key, entry))
                self._background_tasks.add(task)
                task.add_done_callback(self._background_tasks.discard)
            return entry[0]

        # No entry, or a policy that is too old to use without asking
        lock = await self._inflight_locks.get_lock(virtual_key)
        async with lock:
            async with self._cache_lock:
                before = self._cache.get(virtual_key)
            if before is not None and before is not entry:  # another call asked while this one waited
                return before[0]

            try:
                await self._fetch_policy(virtual_key)
            except Exception:  # nosec B110 noqa: S110
                # Security Note: Silently fallback if policy fetch fails to prevent blocking request
                pass

            async with self._cache_lock:
                entry = self._cache.get(virtual_key)
            if entry is None or entry is before:
                return {"allowed_tools": ["_FAIL_CLOSED_"], "blocked_tools": []}
            return entry[0]


def _role_from_the_policies_file() -> dict:
    """The role `enforce_key_policy` chose for this request, empty lists when there is none."""
    return request_policy_ctx.get() or {"allowed_tools": [], "blocked_tools": []}


class RedisPolicyResolver(BasePolicyResolver):
    """The key's own policy in Redis. Redis may be there for sessions only, so a key without one gets its role."""

    def __init__(self, redis_client: redis.Redis, shared_state: Optional[Dict[str, Any]] = None):
        super().__init__(shared_state)
        self.redis_client = redis_client

    @staticmethod
    def _entry(virtual_key: str) -> str:
        return f"shield:rbac:{virtual_key}"

    async def keys_with_a_policy(self, virtual_keys: Collection[str]) -> Set[str]:
        """Those of `virtual_keys` that have a policy of their own, read in one call."""
        if not virtual_keys:
            return set()
        entries = await self.redis_client.mget([self._entry(key) for key in virtual_keys])
        return {key for key, data in zip(virtual_keys, entries) if data}

    async def resolve_policy(self, virtual_key: str) -> dict:
        data = await self.redis_client.get(self._entry(virtual_key))
        if not data:
            return _role_from_the_policies_file()
        policy = jsonio.loads(data)
        try:
            return _with_a_known_key(policy, "Redis policy") if isinstance(policy, dict) else policy
        except _NoPolicyInAnswer as e:
            return _denial(e, virtual_key)  # not cached: Redis is read again on the next call


class _NoPolicyInAnswer(ValueError):
    """The policy source answered, but with no policy. ``reason`` is a fixed string, safe to log."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# Every key of a resolved policy that the proxy reads. A new `policy.get(...)` on it belongs here.
_TOOL_KEYS = ("allowed_tools", "blocked_tools")
_OTHER_POLICY_KEYS = ("allowed_resources", "egress_mode", "allowed_domains", "additional_denied_cidrs", "role_name")


def _holds_a_policy_key(result: dict) -> bool:
    # Null in a tool list is a mistake that `role_tool_sets` denies and logs; in the other keys it means absent.
    return any(key in result for key in _TOOL_KEYS) or any(result.get(key) is not None for key in _OTHER_POLICY_KEYS)


def _with_a_known_key(policy: dict, source: str) -> dict:
    """``policy`` as it is. Every built-in resolver that reads a stored or computed policy calls this.

    ``{}`` is a policy with empty lists. An object with keys, none of which the proxy reads (a
    misspelled key, another rule's result), is not a policy. ``source`` is a fixed string, for the log.
    """
    if policy and not _holds_a_policy_key(policy):
        known = ", ".join(_TOOL_KEYS + _OTHER_POLICY_KEYS)
        raise _NoPolicyInAnswer(f"{source} has a value for none of the policy keys: {known}")
    return policy


def _denial(e: _NoPolicyInAnswer, virtual_key: str) -> dict:
    """The policy that denies every tool, with the audit event that names the cause."""
    AuditLogger.log_security_event(
        event_type="rbac_fetch_failure",
        severity="WARNING",
        details={"reason": e.reason, "error_type": type(e).__name__},
        virtual_key_id=get_virtual_key_id(virtual_key)
    )
    return {"allowed_tools": ["_FAIL_CLOSED_"], "blocked_tools": []}


def role_or_denial(role: Any, virtual_key: str) -> Any:
    """``role`` as a resolver returned it, or the denial when it has names and none that a role can hold.

    A user's own resolver returns a role, which may hold settings only. The built-in ones have
    applied the narrower `_with_a_known_key` to their source.
    """
    if isinstance(role, Mapping) and role and names_a_role_can_hold().isdisjoint(role):
        return _denial(_NoPolicyInAnswer("The resolver's policy has no name of a setting or of a role key"), virtual_key)
    return role


def _policy_from_opa_answer(answer: Any) -> dict:
    """The policy object in OPA's answer. OPA leaves ``result`` out when the decision is undefined."""
    if not isinstance(answer, dict) or "result" not in answer:
        raise _NoPolicyInAnswer("OPA answered without a result")
    policy = answer["result"]
    if not isinstance(policy, dict):
        raise _NoPolicyInAnswer("OPA result is not a policy object")
    return _with_a_known_key(policy, "OPA result")


class OPAPolicyResolver(AbstractCachingPolicyResolver):
    def __init__(self, http_client: httpx.AsyncClient, opa_url: str, shared_state: Optional[Dict[str, Any]] = None):
        super().__init__(shared_state)
        self.http_client = http_client
        self.opa_url = opa_url

    async def _fetch_policy(self, virtual_key: str) -> None:
        try:
            response = await self.http_client.post(
                self.opa_url,
                json={"input": {"virtual_key": virtual_key}},
                timeout=settings.RBAC_FETCH_TIMEOUT_SECONDS
            )
            response.raise_for_status()
            policy = _policy_from_opa_answer(response.json())
            await self._store_policy(virtual_key, policy)
        except Exception as e:
            await self._fetch_failed(virtual_key, e, "OPA")


class VaultPolicyResolver(AbstractCachingPolicyResolver):
    def __init__(self, http_client: httpx.AsyncClient, vault_url: str, vault_token: str, shared_state: Optional[Dict[str, Any]] = None):
        super().__init__(shared_state)
        self.http_client = http_client
        self.vault_url = vault_url
        self.vault_token = vault_token

    async def _fetch_policy(self, virtual_key: str) -> None:
        try:
            # The key is confined to exactly one path segment: percent-encoding stops
            # `/`, `?version=`, `#` and `%` from steering the lookup, and dot segments
            # (which encoding leaves intact and httpx normalises) are refused outright.
            if not virtual_key or virtual_key in (".", ".."):
                raise ValueError("virtual key is not a valid Vault path segment")
            response = await self.http_client.get(
                f"{self.vault_url}/v1/secret/data/shield/tenant/{quote(virtual_key, safe='')}",
                headers={"X-Vault-Token": self.vault_token},
                timeout=settings.RBAC_FETCH_TIMEOUT_SECONDS
            )
            response.raise_for_status()
            data = response.json()
            # Fail closed on a response that is not a tenant policy (e.g. another Vault
            # endpoint's JSON): a missing policy must not become the empty policy {}.
            inner = data.get("data") if isinstance(data, dict) else None
            inner = inner.get("data") if isinstance(inner, dict) else None
            policy = inner.get("policy") if isinstance(inner, dict) else None
            if not isinstance(policy, dict):
                raise ValueError("Vault response has no policy object")
            policy = _with_a_known_key(policy, "Vault policy")
            await self._store_policy(virtual_key, policy)
        except Exception as e:
            await self._fetch_failed(virtual_key, e, "Vault")


class InMemoryPolicyResolver(BasePolicyResolver):
    """The default: the caller's role in the policies file, which is in memory and follows its reloads."""

    async def resolve_policy(self, virtual_key: str) -> dict:
        return _role_from_the_policies_file()


def build_policy_resolver(
    http_client: httpx.AsyncClient,
    shared_state: Dict[str, Any],
    redis_client: Optional[Any] = None,
) -> BasePolicyResolver:
    """Selects the configured RBAC backend.

    Single source of truth so the proxy path and the MCP path cannot resolve the
    same virtual key against different backends. OPA or Vault answers for every key when
    set. A policy in Redis answers for its key. The policies file answers for the rest.
    """
    if settings.OPA_URL:
        return OPAPolicyResolver(http_client, settings.OPA_URL, shared_state)
    if settings.ENABLE_VAULT_SECRETS and settings.VAULT_ADDR and settings.VAULT_TOKEN:
        return VaultPolicyResolver(http_client, settings.VAULT_ADDR, settings.VAULT_TOKEN, shared_state)
    if redis_client is not None:
        return RedisPolicyResolver(redis_client, shared_state)
    return InMemoryPolicyResolver(shared_state)


QUOTE_BYTE = 0x22      # ord('"')
BACKSLASH_BYTE = 0x5C  # ord('\\')
COLON_BYTE = 0x3A      # ord(':')
WHITESPACE_BYTES = (0x20, 0x09, 0x0A, 0x0D)  # ord(' '), ord('\t'), ord('\n'), ord('\r')


class StreamingToolParser:
    """
    Incremental JSON lexer that extracts tool names with bounded retained state.
    Operates purely on byte-streams to prevent Slowloris and OOM attacks.
    """

    def __init__(self):
        self.TARGET_KEYS: Set[bytes] = {b"name", b"method"}
        self.MAX_TOOL_NAME_LEN = 256
        self.reset()

    def reset(self):
        self.state = "SEARCHING"
        self.buffer = bytearray()
        self.target_key_matched = False
        self.escape_next = False

    def feed(self, chunk: bytes) -> list[str]:
        extracted = []
        for byte_int in chunk:
            if self.state == "SEARCHING":
                if byte_int == QUOTE_BYTE:
                    self.state = "IN_STRING"
                    self.buffer.clear()
                    self.escape_next = False

            elif self.state == "IN_STRING":
                if self.escape_next:
                    self.buffer.append(byte_int)
                    self.escape_next = False
                    if len(self.buffer) > self.MAX_TOOL_NAME_LEN:
                        raise ValueError("Security Exception: Tool name exceeds 256 bytes. Potential truncation bypass detected.")
                elif byte_int == BACKSLASH_BYTE:
                    self.escape_next = True
                elif byte_int == QUOTE_BYTE:
                    val = bytes(self.buffer)
                    if self.target_key_matched:
                        extracted.append(val.decode("utf-8", errors="ignore"))
                        self.target_key_matched = False
                        self.state = "SEARCHING"
                    else:
                        if val in self.TARGET_KEYS:
                            self.state = "WAIT_COLON"
                        else:
                            self.state = "SEARCHING"
                else:
                    self.buffer.append(byte_int)
                    if len(self.buffer) > self.MAX_TOOL_NAME_LEN:
                        raise ValueError("Security Exception: Tool name exceeds 256 bytes. Potential truncation bypass detected.")

            elif self.state == "WAIT_COLON":
                if byte_int == COLON_BYTE:
                    self.state = "WAIT_VALUE"
                elif byte_int not in WHITESPACE_BYTES:
                    self.state = "SEARCHING"
                    if byte_int == QUOTE_BYTE:
                        self.state = "IN_STRING"
                        self.buffer.clear()

            elif self.state == "WAIT_VALUE":
                if byte_int == QUOTE_BYTE:
                    self.state = "IN_STRING"
                    self.buffer.clear()
                    self.target_key_matched = True
                elif byte_int not in WHITESPACE_BYTES:
                    self.state = "SEARCHING"

        return extracted


def role_tool_sets(policy: Dict[str, Any]) -> Tuple[Set[str], Set[str]]:
    """(allowed, blocked) tool names of a role. The fail-closed sentinel, which denies every
    tool, when either key holds something other than a string or a list of strings."""
    allowed = read_string_list(policy.get("allowed_tools", []), "allowed_tools")
    blocked = read_string_list(policy.get("blocked_tools", []), "blocked_tools")
    if allowed is None or blocked is None:
        return {"_FAIL_CLOSED_"}, set()
    return set(allowed), set(blocked)


class RBACValidator:
    """
    Fail-Closed Execution validator that validates tool names dynamically across SSE streams or batch JSON-RPC.
    """

    def __init__(self, resolver: BasePolicyResolver):
        self.resolver = resolver

    def check_tool(self, tool_name: str, allowed: set, blocked: set):
        # The fail-closed sentinel denies everything; it is never a grantable tool name.
        if "_FAIL_CLOSED_" in allowed or tool_name in blocked:
            raise ToolAccessForbiddenException(tool_name)
        if allowed and tool_name not in allowed:
            raise ToolAccessForbiddenException(tool_name)

    async def validate_stream(
        self, stream: AsyncGenerator[bytes, None], virtual_key: str
    ) -> AsyncGenerator[bytes, None]:
        """
        Intercepts incoming/outgoing chunked SSE streams and JSON-RPC payloads.
        Uses fail-closed deterministic tool rejection.
        """
        policy = await self.resolver.resolve_policy(virtual_key)
        allowed, blocked = role_tool_sets(policy)

        parser = StreamingToolParser()
        try:
            async for chunk in stream:
                tools = parser.feed(chunk)
                for t in tools:
                    self.check_tool(t, allowed, blocked)
                yield chunk
        except ToolAccessForbiddenException as e:
            # Yield deterministic error chunk and abort stream
            yield e.get_rejection_chunk()
