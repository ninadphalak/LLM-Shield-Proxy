"""Model Context Protocol (MCP) JSON-RPC 2.0 Gateway Router.

Terminates JSON-RPC 2.0 traffic bound for downstream MCP tool servers, enforcing
Virtual Key RBAC (fail-closed), 3-Tier PII/secret sanitization of tool arguments
and tool outputs, and dynamic tools/list catalog pruning. Supports both single
requests and JSON-RPC 2.0 batch arrays per spec.

Callers authenticate exactly as on the guard API: the X-Shield-Virtual-Key (or Bearer)
value must match VALID_VIRTUAL_KEYS, else the request is refused with HTTP 401 before
the body is read. OVERRIDE_CLIENT_AUTH=true admits unmatched callers as "anonymous"
(policy looked up as "anonymous", X-Shield-Upstream-URL ignored). With AIR_GAPPED_MODE on,
an authenticated request with that header is refused with HTTP 403. The caller then passes
the per-key policy layer the provider and guard routes run (`enforce_key_policy` in
api/main.py): policies.yaml role, FAIL_CLOSED refusal of a key without one, agent identity,
rate limit. The role's settings apply to the rest of the request.

Policy keys honoured here, beyond `allowed_tools` / `blocked_tools` and the egress keys
documented in `security/egress_guard.py`:

    "allowed_resources": ["file:///docs/*", "https://kb.example.com/*"]

One string is read as a list of one entry; see `security/role_lists.py` for other forms.

`resources/read` is default-deny: the requested `uri` must match one of these
`fnmatch` patterns (case-sensitive; `*` also matches `/`), compared against the URI
percent-decoded until stable. A URI with a `.` or `..` segment (in any encoding), an
encoded `/` or `\\`, or a backslash is always refused. A fail-closed policy
(`_FAIL_CLOSED_` sentinel from a resolver failure or an empty allowlist under
MCP_EMPTY_ALLOWLIST_MODE=DENY_ALL) refuses every method, including tools/list and resources/read, before any upstream call.

A client connects with `initialize`, `notifications/initialized` and `ping`. They pass the same
checks and scans and go to the MCP server; without one the proxy answers them itself. The proxy
keeps no session: `Mcp-Session-Id` is passed through in both directions. The MCP server may
answer with JSON or an event stream; the client always gets JSON.
"""

from __future__ import annotations

import asyncio
import contextvars
import fnmatch
import functools
import inspect
import logging
import os
import re
import time
from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit, urlunsplit

import httpx
from cachetools import LRUCache
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from starlette.types import Receive

from llm_shield_proxy.api import upstream_io
from llm_shield_proxy.core import jsonio
from llm_shield_proxy.engines import request_scan
from llm_shield_proxy.engines.masking import ScrubVault
from llm_shield_proxy.engines.pii_engine import (
    ScanBudgetExceeded,
    check_scan_budget,
    normalize_and_desmuggle,
    pii_engine,
    scan_budget_error_message,
)
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.observability.audit_sink import AuditPersistenceError
from llm_shield_proxy.security.credentials import match_configured_key
from llm_shield_proxy.security.egress_guard import (
    EgressPolicyViolationError,
    PinnedTarget,
    resolve_pinned_target,
    scan_arguments,
)
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id
from llm_shield_proxy.security.role_lists import read_string_list
from llm_shield_proxy.security.tool_rbac import (
    BasePolicyResolver,
    InMemoryPolicyResolver,
    RedisPolicyResolver,
    _holds_a_policy_key,
    build_policy_resolver,
    role_or_denial,
    role_tool_sets,
)

logger = logging.getLogger(__name__)


def _redact_url_for_audit(url: str) -> str:
    """Reduce a URL to scheme and authority for the signed audit chain.

    The PATH goes too, not just the query, fragment and userinfo. A blocked `tools/call`
    URL is attacker-shaped and identifiers sit in paths as readily as in query params --
    `https://x.test/customer/123-45-6789` would otherwise be written verbatim into a
    tamper-evident record that is meant to contain no raw request content. Nothing is
    lost for forensics: the audit entry already carries `blocked_host`, `resolved_ip` and
    `matched_rule` as their own fields.

    Fails soft, and that is the point: this runs INSIDE the egress-violation handler, so
    an exception here would replace a security rejection with a 500 and lose the audit
    event entirely. `urlsplit(...).port` raises ValueError on a malformed or out-of-range
    port, which an attacker controls, so a URL that cannot be parsed is recorded as
    unparseable rather than allowed to abort the denial.
    """
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname or ""
        host = f"[{hostname}]" if ":" in hostname else hostname
        if parsed.port is not None:
            host += f":{parsed.port}"
        return urlunsplit((parsed.scheme, host, "", "", ""))
    except ValueError:
        return "<unparseable-url>"


mcp_router = APIRouter()

INITIALIZED = "notifications/initialized"
SUPPORTED_METHODS = {"tools/call", "tools/list", "resources/read", "initialize", "ping", INITIALIZED}

# The protocol revisions with an `initialize` handshake over HTTP, latest last.
_HANDSHAKE_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
# What a client can only do for a server that can ask it something; the proxy cannot carry that.
_CLIENT_ONLY_CAPABILITIES = ("roots", "sampling", "elicitation", "tasks")
_PROTOCOL_VERSION = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)
_SESSION_ID = re.compile(r"[\x21-\x7e]{1,4096}")  # the characters the specification allows

# JSON-RPC 2.0 reserved / gateway-specific error codes
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_UPSTREAM_ERROR = -32000

# How much of an MCP server's error reply is read. Its text is never relayed (the client
# gets JSONRPC_UPSTREAM_ERROR), so a little is enough to let the connection go cleanly.
_MCP_ERROR_BODY_LIMIT = 1024

JSONRPC_UNAUTHORIZED = -32001
JSONRPC_TOOL_FORBIDDEN = -32003
# Same reserved code as JSONRPC_TOOL_FORBIDDEN (both are server-error range policy
# denials); named separately so call sites read as what they actually reject.
JSONRPC_EGRESS_FORBIDDEN = -32003

MAX_SANITIZE_DEPTH = 20
MAX_BATCH_SIZE = 100

# Sentinel `_resolve_role` / the RBAC resolvers put in allowed_tools when the caller
# must be denied everything. It is never a grantable tool name.
FAIL_CLOSED_SENTINEL = "_FAIL_CLOSED_"

# A `..` path segment, literal or percent-encoded, with slash or backslash separators.
_DOT_DOT_SEGMENT = re.compile(r"(?:^|[/\\])(?:\.|%2e){2}(?:[/\\?#]|$)", re.IGNORECASE)
# A percent-encoded separator: `..%2f` is a traversal to a server that decodes it.
_ENCODED_SEPARATOR = re.compile(r"%(?:2f|5c)", re.IGNORECASE)
# Decoding rounds before a URI that keeps changing is refused (`%252e` is two rounds).
_MAX_URI_DECODE_ROUNDS = 4


def _get_mcp_policy_resolver_for_app(app: Any) -> BasePolicyResolver:
    """Build the configured MCP resolver against application-scoped state."""
    if not hasattr(app.state, "mcp_rbac_state"):
        from collections import OrderedDict

        from llm_shield_proxy.security.tool_rbac import BoundedLockMap

        app.state.mcp_rbac_state = {
            "cache": OrderedDict(),
            "cache_lock": asyncio.Lock(),
            "inflight_locks": BoundedLockMap(maxsize=1000),
            "background_tasks": set(),
        }
    shared_state = app.state.mcp_rbac_state

    from llm_shield_proxy.engines.vault import vault_store

    http_client = getattr(app.state, "http_client", None) or httpx.AsyncClient()
    redis_client = vault_store.async_client if hasattr(vault_store, "async_client") else None
    return build_policy_resolver(http_client, shared_state, redis_client)


async def get_mcp_policy_resolver(request: Request) -> BasePolicyResolver:
    """Dependency injection provider for the active Pluggable RBAC Engine (MCP scope)."""
    return _get_mcp_policy_resolver_for_app(request.app)


_EVERY_TOOL_REFUSED = (
    "The MCP route is enabled and the %s has no allowed_tools entries. "
    "MCP_EMPTY_ALLOWLIST_MODE=DENY_ALL is fail-closed, so every tools/call request under this policy "
    "will be denied until an allowlist is configured."
)


def _allowlist_warning(policy: Dict[str, Any], mode: str) -> Optional[Tuple[int, str]]:
    """The level and text of the line for a policy whose allowed_tools is empty or cannot be read; None if neither."""
    allowed = read_string_list(policy.get("allowed_tools", []), "allowed_tools")
    if allowed is None or read_string_list(policy.get("blocked_tools", []), "blocked_tools") is None:
        return logging.WARNING, (
            "The MCP route is enabled and a tool list of the %s cannot be read. "
            "Every MCP call under this policy is refused until allowed_tools and blocked_tools are lists of strings."
        )
    if allowed:
        return None

    if mode == "BLOCKLIST_ONLY":
        return logging.CRITICAL, (
            "SECURITY RISK: the MCP route is enabled and the %s has no allowed_tools entries. "
            "MCP_EMPTY_ALLOWLIST_MODE=BLOCKLIST_ONLY permits every tool not explicitly named in "
            "blocked_tools. Use DENY_ALL or configure an allowlist unless this permissive policy is intentional."
        )
    return logging.WARNING, _EVERY_TOOL_REFUSED


_REFUSED_NOTE = "and no tool rules; a call that names its own server is refused"


def _is_unused_default(warning: Tuple[int, str], roles: List[Dict[str, Any]]) -> bool:
    """The line says that every tool is refused, and nothing here sets MCP up: no server and no tool rules.

    The start-up summary says it instead (_REFUSED_NOTE)."""
    return (
        warning[1] == _EVERY_TOOL_REFUSED
        and not os.environ.get("UPSTREAM_MCP_BASE_URL")
        and not any(_holds_a_policy_key({**role, "role_name": None}) for role in roles)
    )


def _warn_for_the_policies_file(roles: List[Dict[str, Any]]) -> bool:
    """One line for each kind of problem in the tool rules of `roles`, with the number of roles that have it.

    True when every tool is refused for every key and no line said so."""
    from llm_shield_proxy.core.config import request_policy_ctx, settings

    def _warning(role: Dict[str, Any]) -> Optional[Tuple[int, str]]:
        token = request_policy_ctx.set(role)  # a role can set MCP_EMPTY_ALLOWLIST_MODE
        try:
            return _allowlist_warning(role, settings.MCP_EMPTY_ALLOWLIST_MODE)
        finally:
            request_policy_ctx.reset(token)

    unsaid = []
    for warning, count in Counter(map(_warning, roles)).items():
        unsaid.append(bool(warning) and _is_unused_default(warning, roles))
        if warning and not unsaid[-1]:
            logger.log(*warning, f"policy of {count} of {len(roles)} roles in use in the policies file")
    if "default_role" not in settings._flattened_policies and settings.SHIELD_FAILURE_MODE != "FAIL_CLOSED":
        unmapped = _warning({})
        unsaid.append(bool(unmapped) and _is_unused_default(unmapped, roles))
        if unmapped and not unsaid[-1]:
            logger.log(*unmapped, "policy of a key without a role")
    return bool(unsaid) and all(unsaid)


async def _warn_for_keys_without_a_redis_policy(resolver: RedisPolicyResolver) -> None:
    """When Redis holds tool policies, say how many configured keys get tools from the policies file instead.

    Deleting a key's policy in Redis does not take its tools away when its role in the file lists some.
    """
    from llm_shield_proxy.core.config import settings

    keys, roles = settings.valid_virtual_keys_set, settings._flattened_policies
    try:
        with_policy = await resolver.keys_with_a_policy(keys)
    except Exception:
        logger.debug("The MCP tool policies in Redis could not be counted at startup.")
        return
    if not with_policy:
        return  # Redis is there for sessions only
    count = 0
    for key in keys - with_policy:
        # The lookup of enforce_key_policy.
        role = next((roles[name] for name in (key, get_virtual_key_id(key), "default_role") if name in roles), None)
        allowed, _ = role_tool_sets(role or {})
        count += bool(allowed) and FAIL_CLOSED_SENTINEL not in allowed
    if count:
        logger.warning(
            "MCP tool policies: %d of %d configured keys have no policy in Redis (shield:rbac:<key>), and their role "
            "has allowed_tools. These keys get their role's tools from the policies file.",
            count,
            len(keys),
        )


async def warn_if_mcp_policy_is_empty_at_startup(app: Any) -> str:
    """Report empty MCP allowlists: those of the roles in the policies file, or that of one startup policy.

    Returns what the start-up summary's MCP line adds when every tool is refused and MCP is not set up, else ""."""
    from llm_shield_proxy.api.main import _policies_active  # imported here: api.main imports this module
    from llm_shield_proxy.core.config import settings

    provider = app.dependency_overrides.get(get_mcp_policy_resolver)
    try:
        if provider is None:
            resolver = _get_mcp_policy_resolver_for_app(app)
        else:
            resolver = provider()
            if inspect.isawaitable(resolver):
                resolver = await resolver
        probe = "__mcp_startup_probe__"
        policy = role_or_denial(await resolver.resolve_policy(probe), probe)
    except Exception as exc:
        logger.warning(
            "The MCP route is enabled, but its resolver could not be inspected at startup (%s). "
            "Verify the deployed resolver's empty-policy and failure behavior before routing tool calls.",
            type(exc).__name__,
        )
        return ""

    from_redis = isinstance(resolver, RedisPolicyResolver)
    note = _REFUSED_NOTE + (", unless Redis holds a tool policy for the key" if from_redis else "")
    if provider is None and _policies_active():
        # Two keys with one role share one object.
        roles = [role or {} for role in {id(role): role for role in settings._flattened_policies.values()}.values()]
        if isinstance(resolver, (InMemoryPolicyResolver, RedisPolicyResolver)):
            all_refused = _warn_for_the_policies_file(roles)
            if isinstance(resolver, RedisPolicyResolver):
                await _warn_for_keys_without_a_redis_policy(resolver)
            return note if all_refused else ""
        if any(_holds_a_policy_key({**role, "role_name": None}) for role in roles):
            logger.warning(
                "The MCP tool rules in the policies file are not applied: %s answers for every key.",
                "OPA_URL" if settings.OPA_URL else "Vault (ENABLE_VAULT_SECRETS)",
            )
    warning = _allowlist_warning(policy, settings.MCP_EMPTY_ALLOWLIST_MODE)
    built_in = provider is None and isinstance(resolver, (InMemoryPolicyResolver, RedisPolicyResolver))
    if warning and built_in and _is_unused_default(warning, []):
        return note
    if warning:
        logger.log(*warning, "startup resolver policy")
    return ""


def _extract_virtual_key(
    x_shield_virtual_key: Optional[str], authorization: Optional[str]
) -> str:
    """Extracts caller identity from X-Shield-Virtual-Key or Authorization Bearer header."""
    if x_shield_virtual_key and x_shield_virtual_key.strip():
        return x_shield_virtual_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        if token:
            return token
    return "anonymous"


def _authenticate_caller(
    x_shield_virtual_key: Optional[str], authorization: Optional[str]
) -> Tuple[Optional[str], bool]:
    """Fail-closed authentication against VALID_VIRTUAL_KEYS, mirroring the guard API.

    Returns ``(policy_key, authenticated)``. ``policy_key`` is the MATCHED configured
    key (the existing Redis/OPA/Vault policy stores are keyed by it), "anonymous" when
    OVERRIDE_CLIENT_AUTH admits an unmatched caller, or None when the caller must be
    refused. A caller-asserted string is never used as an identity on its own.
    """
    from llm_shield_proxy.core.config import settings

    presented = _extract_virtual_key(x_shield_virtual_key, authorization)
    valid_keys = settings.valid_virtual_keys_set
    if valid_keys and presented != "anonymous":
        # Bytes, constant time, no early exit (security/credentials.py).
        matched = match_configured_key(presented, valid_keys)
        if matched is not None:
            return matched, True
    if settings.OVERRIDE_CLIENT_AUTH:
        return "anonymous", False
    return None, False


def _names_upstream(x_shield_upstream_url: Optional[str], authenticated: bool) -> bool:
    """Whether the caller chooses the MCP server: the header of an anonymous caller does not count."""
    return authenticated and bool(x_shield_upstream_url and x_shield_upstream_url.strip())


def _resolve_upstream_url(x_shield_upstream_url: Optional[str], *, authenticated: bool = True) -> Optional[str]:
    """Resolves upstream MCP target from X-Shield-Upstream-URL or UPSTREAM_MCP_BASE_URL env var.

    Only an authenticated caller may redirect the gateway with the header (the target is
    still egress-checked); an anonymous OVERRIDE_CLIENT_AUTH caller gets the operator's.
    """
    if x_shield_upstream_url and _names_upstream(x_shield_upstream_url, authenticated):
        return x_shield_upstream_url.strip()
    return os.environ.get("UPSTREAM_MCP_BASE_URL")


class _PayloadTooLarge(Exception):
    pass


async def _read_body_capped(request: Request, limit: int) -> bytes:
    """Reads the body enforcing `limit` bytes (Content-Length pre-check + streaming total).

    Local equivalent of main.read_body_with_limit (importing main here would be
    circular). Raises _PayloadTooLarge; a bad Content-Length raises ValueError.
    """
    declared = request.headers.get("content-length")
    if declared is not None:
        declared_length = int(declared)  # ValueError on garbage -> caller's 400
        if declared_length < 0:
            raise ValueError("negative Content-Length")
        if declared_length > limit:
            raise _PayloadTooLarge()

    body = bytearray()
    stream_iter = request.stream()
    from llm_shield_proxy.core.config import settings

    # Per-chunk deadline and a total one, as on the proxy path, so a trickled body cannot
    # pin the worker. TimeoutError reaches the caller's 408.
    total = settings.REQUEST_BODY_TIMEOUT_SECONDS
    deadline = time.monotonic() + total if total and total > 0 else None
    while True:
        wait = 5.0 if deadline is None else min(5.0, deadline - time.monotonic())
        if wait <= 0:
            raise TimeoutError()
        try:
            async with asyncio.timeout(wait):
                chunk = await anext(stream_iter)
        except StopAsyncIteration:
            break
        if len(body) + len(chunk) > limit:
            raise _PayloadTooLarge()
        body.extend(chunk)
    return bytes(body)


def _is_fail_closed(allowed: set) -> bool:
    return FAIL_CLOSED_SENTINEL in allowed


def _normalized_resource_uri(uri: str) -> Optional[str]:
    """The fully percent-decoded URI to match patterns against, or None to refuse it.

    The URI is decoded until it stops changing, because an upstream may decode once or
    several times (`%252e%252e` -> `%2e%2e` -> `..`). Refused: an encoded `/` or `\\` at
    any round, a backslash or control character in the decoded form, any `.` or `..`
    segment, and a URI still changing after _MAX_URI_DECODE_ROUNDS.
    """
    current = uri
    for _ in range(_MAX_URI_DECODE_ROUNDS + 1):
        if _ENCODED_SEPARATOR.search(current):
            return None
        decoded = unquote(current, errors="strict")
        if decoded == current:
            break
        current = decoded
    else:
        return None
    if "\\" in current or any(ord(char) < 0x20 or ord(char) == 0x7F for char in current):
        return None
    if any(segment in (".", "..") for segment in current.split("/")):
        return None
    return current


def _is_resource_forbidden(uri: Any, policy: Dict[str, Any]) -> bool:
    """Default-deny check for resources/read against the policy's `allowed_resources` patterns."""
    if not isinstance(uri, str) or not uri:
        return True
    if _DOT_DOT_SEGMENT.search(uri):
        return True
    try:
        normalized = _normalized_resource_uri(uri)
    except UnicodeDecodeError:
        return True  # an escape that is not UTF-8
    if normalized is None:
        return True
    value = policy.get("allowed_resources")
    # None after a value of another form too: no pattern then grants anything.
    patterns = read_string_list(value, "allowed_resources") if value is not None else None
    return not any(fnmatch.fnmatchcase(normalized, p) for p in patterns or [])


def _check_depth(value: Any, depth: int = 0) -> None:
    """Raises ValueError when `value` nests deeper than MAX_SANITIZE_DEPTH (same rule as _sanitize_json)."""
    if depth > MAX_SANITIZE_DEPTH:
        raise ValueError("Maximum payload nesting depth exceeded")
    if isinstance(value, dict):
        for v in value.values():
            _check_depth(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _check_depth(v, depth + 1)


def _is_tool_forbidden(tool_name: str, allowed: set, blocked: set) -> bool:
    # The fail-closed sentinel denies everything; it must not act as a grant for a
    # tool that happens to be named "_FAIL_CLOSED_".
    if FAIL_CLOSED_SENTINEL in allowed:
        return True
    if tool_name in blocked:
        return True
    if allowed and tool_name not in allowed:
        return True
    return False


def _sanitize_json(value: Any, vault: Any, profile: Any, depth: int = 0, *, metered: bool = True) -> Any:
    """Recursively AST-walks arbitrary JSON-RPC params/results through the 3-Tier PII/secret cascade.

    `metered` is False only for what the upstream MCP server returned: that is not request
    text, so it is not charged to the request's scan budget.
    """
    if depth > MAX_SANITIZE_DEPTH:
        raise ValueError("Maximum payload nesting depth exceeded")

    if isinstance(value, str):
        return pii_engine.redact_text(value, vault, profile, metered=metered)
    if isinstance(value, dict):
        return {k: _sanitize_json(v, vault, profile, depth + 1, metered=metered) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_json(v, vault, profile, depth + 1, metered=metered) for v in value]
    return value


async def _sanitize_async(value: Any, vault: Any, profile: Any, *, metered: bool = True) -> Any:
    # The copied context carries the request's scan budget into the worker thread.
    loop = asyncio.get_running_loop()
    work = functools.partial(_sanitize_json, value, vault, profile, metered=metered)
    return await loop.run_in_executor(None, contextvars.copy_context().run, work)


def _inbound_scan_chars(req_data: Any, count_keys: bool = True) -> int:
    """Characters inbound sanitization would charge for every call in `req_data`, at most.

    Counts every string and (`count_keys`, MCP_KEY_PII_POLICY=redact) every key in each
    call's `params` after normalization, as the scan charges them: a superset of what is
    scanned, so the check below can only be stricter.
    """
    total = 0
    stack: List[Any] = [
        item.get("params") for item in (req_data if isinstance(req_data, list) else [req_data]) if isinstance(item, dict)
    ]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            total += len(normalize_and_desmuggle(node)) if node else 0
        elif isinstance(node, dict):
            if count_keys:  # keys are scanned too
                stack.extend(key for key in node if isinstance(key, str))
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return total


def _scan_budget_error_response(error: ScanBudgetExceeded) -> JSONResponse:
    return JSONResponse(
        status_code=413,
        content={
            "jsonrpc": "2.0",
            "id": None,
            "error": {
                "code": JSONRPC_INVALID_REQUEST,
                "message": scan_budget_error_message(error.limit),
                "data": {"type": "scan_budget_exceeded"},
            },
        },
    )


def _prune_tools(tools: List[Dict[str, Any]], allowed: set, blocked: set) -> List[Dict[str, Any]]:
    """Prunes tool definitions not permitted for the active Virtual Key (O(1) membership lookups).

    Only the `tools` array is replaced; sibling keys on the result object (e.g. a
    `nextCursor` pagination token) are left untouched so client-side pagination
    state is never corrupted by RBAC filtering.
    """
    pruned = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = tool.get("name")
        if not name:
            continue
        if _is_tool_forbidden(name, allowed, blocked):
            continue
        pruned.append(tool)
    return pruned


def _jsonrpc_error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _jsonrpc_error_response(req_id: Any, code: int, message: str, status_code: int = 200) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=_jsonrpc_error(req_id, code, message))


async def _enforce_key_policy(request: Request, virtual_key: str, authenticated: bool) -> Optional[JSONResponse]:
    """Runs the per-key policy layer of the provider and guard routes for an MCP caller.

    None to continue, with `settings` serving the role's values from here on; otherwise the
    refusal, with that layer's HTTP status and message in a JSON-RPC error.
    """
    # Imported here: api.main imports this module.
    from llm_shield_proxy.api.main import enforce_key_policy

    virtual_key_id = get_virtual_key_id(virtual_key) if authenticated else "anonymous"
    request.state.virtual_key_id = virtual_key_id
    try:
        _, refused = await enforce_key_policy(request, virtual_key_id, virtual_key if authenticated else None)
    except HTTPException as exc:  # the agent identity check; its details are fixed texts
        return _jsonrpc_error_response(None, JSONRPC_UNAUTHORIZED, str(exc.detail), status_code=exc.status_code)
    if refused is None:
        return None
    code = JSONRPC_TOOL_FORBIDDEN if refused.status_code == 403 else JSONRPC_UPSTREAM_ERROR
    message = jsonio.loads(bytes(refused.body))["error"]["message"]
    response = _jsonrpc_error_response(None, code, message, status_code=refused.status_code)
    if "retry-after" in refused.headers:
        response.headers["Retry-After"] = refused.headers["retry-after"]
    return response


async def _record_event(**event: Any) -> None:
    """Every audit record this route writes: off the event loop when a durable mode waits for the disk."""
    await AuditLogger.write_off_loop(functools.partial(AuditLogger.log_security_event, **event))


async def _within_entity_limit(virtual_key_id: str, entities: int, method: str) -> bool:
    """The entity-weighted limit of the provider routes (ENABLE_BLAST_RADIUS_LIMITS), charged
    with the values replaced in one MCP call; the key has one budget on all routes."""
    from llm_shield_proxy.core.config import settings

    if not settings.ENABLE_BLAST_RADIUS_LIMITS or entities <= 0:
        return True
    from llm_shield_proxy.security.rate_limit import blast_radius_limiter

    if await blast_radius_limiter.check_blast_radius(virtual_key_id, entities):
        return True
    await _record_event(
        event_type="BLAST_RADIUS_EXCEEDED",
        severity="CRITICAL",
        details={"reason": "Data exfiltration threshold exceeded", "method": method, "total_entities_detected": entities},
        virtual_key_id=virtual_key_id,
    )
    return False


def _client_gone_response() -> Response:
    """For a client that disconnected while the MCP server was answering; nobody reads it.

    No audit record, as for a call that is answered: the MCP route records refusals and
    MCP server failures, and this is neither (the provider routes' 499 record is their
    per-request redaction record, which this route does not write).
    """
    logger.info("Client disconnected before the MCP server answered; the MCP request was stopped.")
    return Response(status_code=499)


class _SentWithoutRecord(AuditPersistenceError):
    """The MCP server failed to answer a call, and the record of that could not be written."""


# What `tool_name_for_audit` said of the tool names last used, so that a call to a known tool
# does not run the detectors again: at most 1,024 names of at most 256 characters. The header
# rules it uses do not depend on the role. Used on the event loop only.
_checked_tool_names: LRUCache[str, Tuple[Optional[str], List[str]]] = LRUCache(maxsize=1024)


async def _record_allowed_tool(tool_name: Any, virtual_key_id: str, role_name: Any, request_id: Optional[str]) -> None:
    """The record of a tool call that passed every check, before it is sent: when a durable mode
    cannot write it, the call is not sent. It names the tool as the record of a forbidden one does."""
    checked = _checked_tool_names.get(tool_name)
    if checked is None:
        audit_name = functools.partial(request_scan.tool_name_for_audit, tool_name)
        checked = await asyncio.get_running_loop().run_in_executor(None, contextvars.copy_context().run, audit_name)
        if any(checked):  # neither: too long, or a detector failed
            _checked_tool_names[tool_name] = checked
    named, name_types = checked
    details: Dict[str, Any] = {
        "tool_name": named,
        "method": "tools/call",
        "applied_role_name": role_name,
        "request_id": request_id or "n/a",
    }
    if name_types:
        details["tool_name_entity_types"] = name_types
    elif named is None and len(tool_name) > 256:
        # Too long to write: which tool ran can still be told.
        details["tool_name_fingerprint"] = get_virtual_key_id(tool_name)
        details["tool_name_length"] = len(tool_name)
    await _record_event(event_type="mcp_tool_allowed", severity="INFO", details=details, virtual_key_id=virtual_key_id)


@dataclass
class _Exchange:
    """The MCP headers of one HTTP request, and what the MCP server said about its session."""

    headers: Dict[str, str]
    has_session: bool = False
    in_batch: bool = False
    accepted: bool = False  # the notification was taken
    issued_session: Optional[str] = None
    session_ended: bool = False

    @classmethod
    def of(cls, request: Request, in_batch: bool) -> Optional["_Exchange"]:
        """None when the session id is not one the specification allows."""
        headers = {"accept": "application/json, text/event-stream"}
        version = request.headers.get("mcp-protocol-version", "")
        if _PROTOCOL_VERSION.fullmatch(version):
            headers["mcp-protocol-version"] = version
        session_id = request.headers.get("mcp-session-id")
        if session_id is not None:
            if not _SESSION_ID.fullmatch(session_id):
                return None
            headers["mcp-session-id"] = session_id
        return cls(headers, has_session=session_id is not None, in_batch=in_batch)


def _is_answer_to(req_id: Any, event: bytes) -> bool:
    """Whether an event holds the response with this id. A request of the server has a `method`,
    and its ids are its own, so it can carry the same number."""
    try:
        message = jsonio.loads(event)
    except ValueError:
        return False
    return isinstance(message, dict) and "method" not in message and "id" in message and message["id"] == req_id


def _initialize_params(params: Dict[str, Any]) -> Dict[str, Any]:
    """The client's `initialize` params without what the proxy cannot carry, and without the links
    in `clientInfo`: they are for display, and each would be looked up by the egress check."""
    params = dict(params)
    for member, dropped in (("capabilities", _CLIENT_ONLY_CAPABILITIES), ("clientInfo", ("websiteUrl", "icons"))):
        if isinstance(params.get(member), dict):
            params[member] = {name: value for name, value in params[member].items() if name not in dropped}
    return params


def _served_capabilities(offered: Any, policy: Dict[str, Any]) -> Dict[str, Any]:
    """The capabilities of the MCP server that this route serves: tools, and resources for a role
    that may read some. Without `listChanged` and `subscribe`, which need an event stream."""
    names = ("tools", "resources") if policy.get("allowed_resources") else ("tools",)
    return {name: {} for name in names if isinstance(offered, dict) and name in offered}


def _own_answer(method: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """The result of `initialize` or `ping` when no MCP server is configured."""
    if method != "initialize":
        return {}
    from llm_shield_proxy.api.main import APP_VERSION

    asked = params.get("protocolVersion")
    return {
        "protocolVersion": asked if asked in _HANDSHAKE_VERSIONS else _HANDSHAKE_VERSIONS[-1],
        "capabilities": {"tools": {}},
        "serverInfo": {"name": "llm-shield-proxy", "version": APP_VERSION},
    }


async def _process_single_call(
    item: Any,
    allowed: set,
    blocked: set,
    audit_id: str,
    upstream: Optional[PinnedTarget],
    http_client: httpx.AsyncClient,
    egress_policy: Dict[str, Any],
    exchange: _Exchange,
    scan_keys: bool = True,
    client_receive: Optional[Receive] = None,
    request_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Processes one JSON-RPC 2.0 request object (batch item or the sole top-level request).

    Returns the JSON-RPC response object, or None if `item` is a notification
    (no `id` member) — per spec, notifications never receive a response. With
    `client_receive`, a client that disconnects while the MCP server is answering stops
    the call with `upstream_io.ClientGone`. `audit_id` is the caller's id on
    every route (a key's fingerprint, or "anonymous"), never the credential itself.
    """
    has_id = isinstance(item, dict) and "id" in item
    req_id = item.get("id") if isinstance(item, dict) else None

    if not isinstance(item, dict) or item.get("jsonrpc") != "2.0" or not isinstance(item.get("method"), str):
        return _jsonrpc_error(req_id, JSONRPC_INVALID_REQUEST, "Invalid Request: malformed JSON-RPC 2.0 envelope") if has_id else None

    method = item.get("method")
    params = item.get("params") or {}
    if not isinstance(params, dict):
        return _jsonrpc_error(req_id, JSONRPC_INVALID_REQUEST, "Invalid Request: params must be an object") if has_id else None

    if method not in SUPPORTED_METHODS:
        return _jsonrpc_error(req_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}") if has_id else None
    if (method == INITIALIZED) == has_id and method in (INITIALIZED, "initialize", "ping"):
        # A notification sent as a request, or a request sent as a notification.
        return _jsonrpc_error(req_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}") if has_id else None
    if method == "initialize":
        if exchange.in_batch:
            return _jsonrpc_error(req_id, JSONRPC_INVALID_REQUEST, "Invalid Request: initialize must not be part of a batch")
        params = _initialize_params(params)

    # Fail-Closed Gate: tool authorization is checked BEFORE the scan, any upstream routing
    # or attacker-controlled DNS resolution, on the tool name alone.
    #
    # The ordering is the point. When the egress scan below sat above this block, a
    # caller whose role forbids the tool could still make the gateway resolve any
    # hostname it put in `params`: an outbound DNS probe performed on behalf of someone
    # not authorised to call anything. Resolution is attacker-directed work, so it
    # happens only once the caller has been allowed to make the call at all. Before the
    # scan as well: a forbidden call costs no scan of its arguments, and its CRITICAL
    # record is written whatever the rest of the call holds (deep nesting, personal data,
    # a detector that fails). The record names the tool only when the name carries no
    # personal data; otherwise it names the entity types.
    tool_name = params.get("name") if method == "tools/call" else None
    if method == "tools/call":
        if not isinstance(tool_name, str) or not tool_name or _is_tool_forbidden(tool_name, allowed, blocked):
            # A detector call: off the event loop, like the request scan (a batch holds up
            # to MAX_BATCH_SIZE forbidden calls).
            audit_name = functools.partial(request_scan.tool_name_for_audit, tool_name)
            named, name_types = await asyncio.get_running_loop().run_in_executor(
                None, contextvars.copy_context().run, audit_name
            )
            details: Dict[str, Any] = {"reason": "Tool forbidden for active role", "tool_name": named, "method": method}
            if name_types:
                details["tool_name_entity_types"] = name_types
            await _record_event(
                event_type="mcp_tool_forbidden",
                severity="CRITICAL",
                details=details,
                virtual_key_id=audit_id,
            )
            return _jsonrpc_error(req_id, JSONRPC_TOOL_FORBIDDEN, "Tool forbidden for active role") if has_id else None
    elif _is_fail_closed(allowed):
        # A fail-closed role has no grants at all, so tools/list and resources/read are
        # refused here too rather than reaching the upstream server.
        await _record_event(
            event_type="mcp_method_forbidden",
            severity="CRITICAL",
            details={"reason": "Fail-closed policy denies every method", "method": method},
            virtual_key_id=audit_id,
        )
        return _jsonrpc_error(req_id, JSONRPC_TOOL_FORBIDDEN, "Forbidden for active role") if has_id else None
    elif method == "resources/read" and _is_resource_forbidden(params.get("uri"), egress_policy):
        await _record_event(
            event_type="mcp_resource_forbidden",
            severity="CRITICAL",
            # The URI itself is caller-shaped and may carry identifiers; log only its form.
            details={
                "reason": "Resource not in allowed_resources",
                "method": method,
                "resource": _redact_url_for_audit(params.get("uri")) if isinstance(params.get("uri"), str) else None,
            },
            virtual_key_id=audit_id,
        )
        return _jsonrpc_error(req_id, JSONRPC_TOOL_FORBIDDEN, "Resource forbidden for active role") if has_id else None

    # One depth limit over everything that will be forwarded, so neither the scan nor the
    # egress scan below can be cut short by nesting (both fail closed past it anyway).
    try:
        _check_depth(params)
    except ValueError:
        return _jsonrpc_error(req_id, JSONRPC_INVALID_REQUEST, "Payload nesting depth exceeded") if has_id else None

    # The request scan, before anything below reads, logs or audits the call's values. Every
    # string in params is scanned and every key is scanned like a body key
    # (MCP_KEY_PII_POLICY): `arguments`, `_meta` and every other sibling. A tool name with
    # personal data refuses the call: a rewritten name could not match a tool. Inbound
    # values get Faker-backed synthetic stand-ins (not a literal "[REDACTED]" marker) so
    # they keep passing strict upstream tool schemas (EmailStr, phone/SSN formats, etc.).
    # Tenant profiles are keyed by the fingerprint, as on every other path.
    active_profile = pii_engine.get_profile(audit_id)
    inbound_vault = Vault(synthetic=True)
    try:
        scanned = await request_scan.scan_request(
            route=request_scan.ROUTE_MCP,
            method=method,
            body=params,
            vault=inbound_vault,
            profile=active_profile,
            virtual_key_id=audit_id,
            max_depth=MAX_SANITIZE_DEPTH,
            mcp_scan_keys=scan_keys,
        )
    except request_scan.RequestRefused as refusal:
        error = refusal.content.get("error", {})
        return _jsonrpc_error(req_id, int(error.get("code", JSONRPC_INVALID_REQUEST)), str(error.get("message", ""))) if has_id else None
    except ScanBudgetExceeded:
        raise  # refused for the whole request by the gateway, not as this call's error
    except ValueError:
        return _jsonrpc_error(req_id, JSONRPC_INVALID_REQUEST, "Payload nesting depth exceeded") if has_id else None
    forward_params: Dict[str, Any] = scanned.body
    if method == "initialize" and params.get("protocolVersion") in _HANDSHAKE_VERSIONS:
        forward_params["protocolVersion"] = params["protocolVersion"]  # a custom pattern may match dates

    # SSRF / DNS-rebinding gate, for EVERY supported method rather than only
    # `tools/call`. `resources/read` exists to fetch a URI, and it used to skip this
    # gate entirely: a `resources/read` naming the cloud metadata endpoint was forwarded
    # upstream unchecked. The scan also covers the whole of `params`, not just
    # `params["arguments"]`, because a URL in a sibling field such as `_meta` reaches an
    # upstream tool exactly as readily as one inside `arguments`.
    #
    # Scanning the whole of `params` subsumes `params["arguments"]`, so there is no
    # second pass over the arguments. One used to follow this, purely so the audit
    # record could name the tool; it resolved every argument URL a second time, which
    # doubled outbound DNS on every allowed call. `tool_name` is in this record instead.
    try:
        checked = await scan_arguments(params, egress_policy)
    except EgressPolicyViolationError as exc:
        await _record_event(
            event_type="mcp_egress_policy_violation",
            severity="CRITICAL",
            details={
                "reason": exc.reason,
                "tool_name": tool_name,
                "method": method,
                "blocked_url": _redact_url_for_audit(exc.url),
                "blocked_host": exc.host,
                "resolved_ip": exc.matched_ip,
                "matched_rule": exc.matched_rule,
                "applied_role_name": egress_policy.get("role_name", audit_id),
            },
            virtual_key_id=audit_id,
        )
        return (
            _jsonrpc_error(
                req_id,
                JSONRPC_EGRESS_FORBIDDEN,
                "SSRF Policy Violation: Target IP/Host forbidden by egress policy",
            )
            if has_id
            else None
        )

    if upstream is None:
        if method in ("initialize", "ping", INITIALIZED):
            exchange.accepted = True
            return {"jsonrpc": "2.0", "id": req_id, "result": _own_answer(method, params)} if has_id else None
        return _jsonrpc_error(req_id, JSONRPC_UPSTREAM_ERROR, "No upstream MCP server configured") if has_id else None

    # SSRF Gate, second half: re-check anything sanitization INTRODUCED.
    #
    # The gate above deliberately ran on the raw arguments, on the reasoning that those
    # are what an upstream tool receives. They are not. What goes upstream is the
    # sanitized copy, and inbound sanitization uses `Vault(synthetic=True)`, which
    # substitutes realistic look-alike values rather than bracketed markers. When PII
    # sits inside a URL's authority the substitution rewrites the host:
    #
    #     checked   https://bob@example.com.attacker.example/x
    #     forwarded https://jacksondaniel@example.net/x
    #
    # A different registrable domain, never resolved, never evaluated, handed to the
    # upstream tool to dial. Both halves are needed: the raw check still catches a
    # forbidden host that sanitization leaves alone.
    #
    # Only the DIFFERENCE is evaluated, so a payload sanitization did not rewrite -- the
    # overwhelming majority -- costs no additional DNS at all.
    try:
        if forward_params != params:
            await scan_arguments(forward_params, egress_policy, checked=checked)
    except EgressPolicyViolationError as exc:
        await _record_event(
            event_type="mcp_egress_policy_violation",
            severity="CRITICAL",
            details={
                "reason": exc.reason,
                "method": method,
                # Names the half that caught it: this URL was not in the client's
                # request, it was produced by redaction, so an operator reading the
                # chain is not left hunting for a host the caller never sent.
                "detected_in": "sanitized_payload",
                "blocked_url": _redact_url_for_audit(exc.url),
                "blocked_host": exc.host,
                "resolved_ip": exc.matched_ip,
                "matched_rule": exc.matched_rule,
                "applied_role_name": egress_policy.get("role_name", audit_id),
            },
            virtual_key_id=audit_id,
        )
        return (
            _jsonrpc_error(
                req_id,
                JSONRPC_EGRESS_FORBIDDEN,
                "SSRF Policy Violation: Target IP/Host forbidden by egress policy",
            )
            if has_id
            else None
        )

    if not await _within_entity_limit(audit_id, scanned.entities, method):
        return _jsonrpc_error(req_id, JSONRPC_UPSTREAM_ERROR, "Data exfiltration threshold exceeded.") if has_id else None

    if method == "tools/call":
        await _record_allowed_tool(tool_name, audit_id, egress_policy.get("role_name", audit_id), request_id)

    forward_payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": forward_params}
    if method == INITIALIZED:
        del forward_payload["id"]

    try:
        # Reuse the app's shared, pooled HTTP/2 client rather than opening a fresh
        # connection per call: under sustained agentic traffic a per-call client
        # here would mean a fresh TCP/TLS handshake for every tool invocation.
        # `upstream.url` holds the IP that cleared the egress check, with the real
        # hostname carried in Host/sni_hostname, so httpx cannot re-resolve the name
        # and land somewhere the policy rejected.
        #
        # Read like a provider reply: 30 s between two pieces as before, the attempt limit
        # for the whole reply (HTTP_TIMEOUT_SECONDS, or UPSTREAM_ATTEMPT_TIMEOUT_SECONDS),
        # at most MAX_UPSTREAM_RESPONSE_BYTES, and stopped when the proxy drains or the
        # client disconnects.
        upstream_res, upstream_body = await upstream_io.send_bounded(
            http_client,
            http_client.build_request(
                "POST",
                upstream.url,
                content=jsonio.dumps(forward_payload),
                headers={"content-type": "application/json", **exchange.headers, **upstream.headers},
                extensions=upstream.extensions,
                timeout=30.0,
            ),
            _MCP_ERROR_BODY_LIMIT,
            client_receive=client_receive,
            is_answer=functools.partial(_is_answer_to, req_id),
        )
        # The server no longer knows this session: the client has to be told with the same status.
        exchange.session_ended = exchange.has_session and upstream_res.status_code == 404
        upstream_res.raise_for_status()
        if method == INITIALIZED:
            exchange.accepted = True
            return None
        upstream_json = jsonio.loads(upstream_body)
    except upstream_io.ClientGone:
        raise  # not an MCP server failure: the gateway ends the whole request
    except Exception as exc:
        try:
            await _record_event(
                event_type="mcp_upstream_failure",
                severity="CRITICAL",
                details={"reason": "MCP Upstream Unavailable", "error_type": type(exc).__name__, "method": method},
                virtual_key_id=audit_id,
            )
        except AuditPersistenceError as unwritten:
            raise _SentWithoutRecord() from unwritten
        return _jsonrpc_error(req_id, JSONRPC_UPSTREAM_ERROR, "Upstream MCP server unreachable") if has_id else None

    if not isinstance(upstream_json, dict):
        upstream_json = {"jsonrpc": "2.0", "id": req_id, "result": upstream_json}

    # Dynamic Discovery: prune tool definitions not permitted for the active Virtual Key.
    if method == "tools/list":
        result = upstream_json.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            result["tools"] = _prune_tools(result["tools"], allowed, blocked)

    version = None
    if method == "initialize" and isinstance(upstream_json.get("result"), dict):
        result = upstream_json["result"]
        result["capabilities"] = _served_capabilities(result.get("capabilities"), egress_policy)
        version = result.get("protocolVersion")
        session_id = upstream_res.headers.get("mcp-session-id", "")
        exchange.issued_session = session_id if _SESSION_ID.fullmatch(session_id) else None

    # Outbound Scan: neutralize any leaked secrets/PII in upstream tool outputs before returning
    # to the client. Uses one-way ScrubVault ("[REDACTED]") since this is terminal, human/agent
    # facing text rather than a payload that must satisfy another schema validator.
    # Every upstream-originated member is scrubbed, not only `result`: a tool can put the
    # same data in `error.message` / `error.data` (or an unknown member) with HTTP 200.
    outbound_vault = ScrubVault()
    try:
        for member in list(upstream_json):
            if member in ("jsonrpc", "id") or upstream_json[member] is None:
                continue
            # The upstream server's reply, not request text: not charged to the budget.
            upstream_json[member] = await _sanitize_async(
                upstream_json[member], outbound_vault, active_profile, metered=False
            )
    except ValueError:
        return _jsonrpc_error(req_id, JSONRPC_INVALID_REQUEST, "Upstream payload nesting depth exceeded") if has_id else None

    if not has_id:
        return None
    if version in _HANDSHAKE_VERSIONS:  # as sent: a custom pattern may match dates
        upstream_json["result"]["protocolVersion"] = version
    upstream_json["id"] = req_id
    return upstream_json


async def _resolve_role(policy_resolver: BasePolicyResolver, virtual_key: str) -> Tuple[set, set, Dict[str, Any]]:
    from llm_shield_proxy.core.config import settings

    policy = role_or_denial(await policy_resolver.resolve_policy(virtual_key), virtual_key)
    allowed, blocked = role_tool_sets(policy)
    if not allowed and settings.MCP_EMPTY_ALLOWLIST_MODE != "BLOCKLIST_ONLY":
        allowed.add(FAIL_CLOSED_SENTINEL)
    return allowed, blocked, policy


async def _unknown_caller(request: Request, x_shield_virtual_key: Optional[str], authorization: Optional[str]) -> Response:
    from llm_shield_proxy.api.main import _record_refused

    presented = _extract_virtual_key(x_shield_virtual_key, authorization)
    await _record_refused(request, "" if presented == "anonymous" else presented, 401)
    return _jsonrpc_error_response(None, JSONRPC_UNAUTHORIZED, "Unauthorized: invalid or missing virtual key", status_code=401)


@mcp_router.api_route("/v1/mcp/", methods=["GET", "DELETE", "PUT", "PATCH", "HEAD"], include_in_schema=False)
@mcp_router.api_route("/v1/mcp", methods=["GET", "DELETE", "PUT", "PATCH", "HEAD"], include_in_schema=False)
async def mcp_post_only(
    request: Request,
    x_shield_virtual_key: Optional[str] = Header(None, alias="X-Shield-Virtual-Key"),
    authorization: Optional[str] = Header(None),
) -> Response:
    """405, as the MCP specification asks of a server without event streams (GET) or sessions (DELETE)."""
    if _authenticate_caller(x_shield_virtual_key, authorization)[0] is None:
        return await _unknown_caller(request, x_shield_virtual_key, authorization)
    return Response(status_code=405, headers={"Allow": "POST"})


@mcp_router.post("/v1/mcp/", include_in_schema=False)
@mcp_router.post("/v1/mcp")
async def mcp_gateway(
    request: Request,
    x_shield_virtual_key: Optional[str] = Header(None, alias="X-Shield-Virtual-Key"),
    x_shield_upstream_url: Optional[str] = Header(None, alias="X-Shield-Upstream-URL"),
    authorization: Optional[str] = Header(None),
    policy_resolver: BasePolicyResolver = Depends(get_mcp_policy_resolver),
) -> Response:
    """MCP JSON-RPC 2.0 gateway: RBAC-gated, sanitized transport dispatcher to upstream MCP servers.

    Accepts both a single JSON-RPC 2.0 request object and a batch (array) of request
    objects per spec section 6. Batch items without an `id` are notifications and are
    silently dropped from the response; if a batch yields no responses at all, an empty
    204 is returned rather than an empty JSON array (also per spec).
    """
    from llm_shield_proxy.api.main import written_role_name
    from llm_shield_proxy.core.config import settings

    # Authenticate BEFORE reading or parsing the body, so an unauthenticated caller can
    # make the worker do no body buffering, parsing, policy lookup or upstream work.
    virtual_key, authenticated = _authenticate_caller(x_shield_virtual_key, authorization)
    if virtual_key is None:
        return await _unknown_caller(request, x_shield_virtual_key, authorization)

    # Also before the body is read, as on the provider routes.
    refused = await _enforce_key_policy(request, virtual_key, authenticated)
    if refused is not None:
        return refused
    # One id for limits, profile and audit records, as on the provider routes.
    audit_id = request.state.virtual_key_id

    # Refused before the body is read and before any lookup of the name.
    if settings.AIR_GAPPED_MODE and _names_upstream(x_shield_upstream_url, authenticated):
        await _record_event(
            event_type="mcp_egress_policy_violation",
            severity="CRITICAL",
            details={
                "reason": "air_gapped_mode",
                "method": "upstream_routing",
                "blocked_url": _redact_url_for_audit(x_shield_upstream_url or ""),
            },
            virtual_key_id=audit_id,
        )
        return _jsonrpc_error_response(
            None,
            JSONRPC_EGRESS_FORBIDDEN,
            "X-Shield-Upstream-URL is not available: with AIR_GAPPED_MODE on, /v1/mcp calls only "
            "the MCP server in UPSTREAM_MCP_BASE_URL. Remove the header.",
            status_code=403,
        )

    try:
        raw_body = await _read_body_capped(request, settings.MAX_PAYLOAD_SIZE_BYTES)
    except _PayloadTooLarge:
        return _jsonrpc_error_response(None, JSONRPC_INVALID_REQUEST, "Invalid Request: payload too large", status_code=413)
    except ValueError:
        return _jsonrpc_error_response(None, JSONRPC_INVALID_REQUEST, "Invalid Request: bad Content-Length", status_code=400)
    except TimeoutError:
        return _jsonrpc_error_response(None, JSONRPC_INVALID_REQUEST, "Invalid Request: body read timed out", status_code=408)

    try:
        req_data = jsonio.loads(raw_body) if raw_body else {}
    except Exception:
        return _jsonrpc_error_response(None, JSONRPC_PARSE_ERROR, "Parse error: invalid JSON payload")

    if not isinstance(req_data, (dict, list)):
        return _jsonrpc_error_response(None, JSONRPC_INVALID_REQUEST, "Invalid Request: malformed JSON-RPC 2.0 envelope")

    if isinstance(req_data, dict) and "method" in req_data and not isinstance(req_data["method"], str):
        not_text = "Invalid Request: method must be a string"
        return _jsonrpc_error_response(req_data.get("id"), JSONRPC_INVALID_REQUEST, not_text, status_code=400)

    exchange = _Exchange.of(request, in_batch=isinstance(req_data, list))
    if exchange is None:
        return _jsonrpc_error_response(None, JSONRPC_INVALID_REQUEST, "Invalid Request: bad Mcp-Session-Id", status_code=400)

    # The whole request is checked against its scan budget before any call is forwarded:
    # a batch goes upstream one call at a time, so a budget hit on a later call would
    # come after earlier calls had already left.
    scan_keys = settings.MCP_KEY_PII_POLICY != "pass"
    try:
        check_scan_budget(_inbound_scan_chars(req_data, count_keys=scan_keys))
    except ScanBudgetExceeded as budget_error:
        return _scan_budget_error_response(budget_error)

    upstream_url = _resolve_upstream_url(x_shield_upstream_url, authenticated=authenticated)
    allowed, blocked, egress_policy = await _resolve_role(policy_resolver, virtual_key)
    # Records name the role as the other routes do, unless the resolver's policy names its own.
    own_name = egress_policy.get("role_name")
    role_name = written_role_name(own_name, audit_id) if own_name else request.state.applied_role_name
    egress_policy = {**egress_policy, "role_name": role_name}

    # SSRF / DNS-Rebinding Gate: a target the client named (X-Shield-Upstream-URL) is the
    # actual destination of the outbound request below -- it must clear the same egress
    # firewall applied to URLs found inside tool arguments, not just those. The operator's own
    # (UPSTREAM_MCP_BASE_URL) may be on a private or loopback address, not on a link-local
    # one; the rules of the caller's policy hold for both. Checked once per gateway call since upstream_url is
    # constant across an entire batch.
    #
    # `resolve_pinned_target` both checks and PINS: it returns the validated IP already
    # substituted into the URL. Validating here and then handing the hostname to httpx would
    # let it resolve a second time at connect, so a low-TTL attacker zone could answer public
    # to this check and 169.254.169.254 to the connection. The pin is what closes that window.
    upstream: Optional[PinnedTarget] = None
    operator_set = not _names_upstream(x_shield_upstream_url, authenticated)
    if upstream_url:
        try:
            upstream = await resolve_pinned_target(upstream_url, egress_policy, operator_set=operator_set)
        except EgressPolicyViolationError as exc:
            await _record_event(
                event_type="mcp_egress_policy_violation",
                severity="CRITICAL",
                details={
                    "reason": exc.reason,
                    "method": "upstream_routing",
                    "blocked_url": _redact_url_for_audit(exc.url),
                    "blocked_host": exc.host,
                    "resolved_ip": exc.matched_ip,
                    "matched_rule": exc.matched_rule,
                    "applied_role_name": egress_policy.get("role_name", audit_id),
                },
                virtual_key_id=audit_id,
            )
            if operator_set and exc.reason.startswith("dns_resolution_"):  # as for EGRESS_GATEWAY_URL
                return _jsonrpc_error_response(
                    None,
                    JSONRPC_UPSTREAM_ERROR,
                    "The proxy could not resolve the host name in UPSTREAM_MCP_BASE_URL.",
                    status_code=503,
                )
            return _jsonrpc_error_response(
                None, JSONRPC_EGRESS_FORBIDDEN, "SSRF Policy Violation: Upstream target forbidden by egress policy"
            )

    http_client = getattr(request.app.state, "http_client", None)
    if http_client is None:
        # Defensive fallback for contexts without the app lifespan (e.g. isolated unit
        # tests). Cached on app.state so repeated calls still share one pooled client
        # instead of opening a fresh connection per request.
        http_client = httpx.AsyncClient()
        request.app.state.http_client = http_client

    if isinstance(req_data, list):
        if not req_data:
            return _jsonrpc_error_response(None, JSONRPC_INVALID_REQUEST, "Invalid Request: empty batch")
        if len(req_data) > MAX_BATCH_SIZE:
            return _jsonrpc_error_response(
                None, JSONRPC_INVALID_REQUEST, f"Invalid Request: batch exceeds {MAX_BATCH_SIZE} item limit"
            )

        responses = []
        try:
            for item in req_data:
                try:
                    resp = await _process_single_call(
                        item, allowed, blocked, audit_id, upstream, http_client, egress_policy, exchange, scan_keys,
                        client_receive=request.receive, request_id=getattr(request.state, "request_id", None),
                    )
                except AuditPersistenceError as unwritten:
                    # Only this call fails: an HTTP 500 for the batch would lose the results of
                    # the calls that ran, and the client would send those again.
                    logger.error("MCP batch: the audit record of a call was not written, so the call failed")
                    resp = None
                    if isinstance(item, dict) and "id" in item:
                        outcome = (
                            "The call was sent and may have run" if isinstance(unwritten, _SentWithoutRecord)
                            else "The call was not sent"
                        )
                        message = f"The audit record of this call could not be written. {outcome}."
                        resp = _jsonrpc_error(item["id"], JSONRPC_UPSTREAM_ERROR, message)
                if resp is not None:
                    responses.append(resp)
        except ScanBudgetExceeded as budget_error:
            # Unreachable after the check above, which counts a superset; kept so the
            # refusal never surfaces as a 500.
            return _scan_budget_error_response(budget_error)
        except upstream_io.ClientGone:
            # The calls after this one are never sent: nobody is left to read their replies.
            return _client_gone_response()

        if not responses:
            return Response(status_code=204)
        return JSONResponse(status_code=200, content=responses)

    try:
        resp = await _process_single_call(
            req_data, allowed, blocked, audit_id, upstream, http_client, egress_policy, exchange, scan_keys,
            client_receive=request.receive, request_id=getattr(request.state, "request_id", None),
        )
    except ScanBudgetExceeded as budget_error:
        return _scan_budget_error_response(budget_error)
    except upstream_io.ClientGone:
        return _client_gone_response()
    if exchange.session_ended:
        ended = "The MCP server ended this session. Connect again."
        return _jsonrpc_error_response(req_data.get("id"), JSONRPC_UPSTREAM_ERROR, ended, status_code=404)
    if resp is None:
        if req_data.get("method") == INITIALIZED and "id" not in req_data:
            return Response(status_code=202 if exchange.accepted else 400)
        return Response(status_code=204)
    session = {"Mcp-Session-Id": exchange.issued_session} if exchange.issued_session else None
    return JSONResponse(status_code=200, content=resp, headers=session)
