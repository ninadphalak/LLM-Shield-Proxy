"""Runs the reference request walk next to the live one and compares them.

`install()` wraps `PIIEngine.redact_payload`. Each outermost call then also runs the copy in
tests/reference/request_shape_walk.py on a deep copy of the body and on a copy of the vault
as it was before the live call, and compares:

- the returned body, exactly (key order and types included);
- the exception, by type and message, when either walk raises;
- what the call left in the vault (stand-ins, one-way tokens, counters, the Redis hash);
- what it charged to the request's scan budget, when one was open;
- the unmapped-blob audit records it made.

The reference run does not touch anything the live one can see: it runs in a copied context
with a scan budget of its own (same limit, same amount already spent), no session scan cache,
no new-value counter, its audit records kept to itself and its log lines dropped.

A difference is an AssertionError raised in the test that made the call. Its message names the
JSON paths and the types that differ, never a value. Calls that cannot be compared faithfully
are skipped and counted by reason (see `stats`).
"""

from __future__ import annotations

import contextvars
import copy
import inspect
import logging
import re
import threading
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

import orjson

from llm_shield_proxy.engines import crypto_vault, scan_cache
from llm_shield_proxy.engines import pii_engine as live_module
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.crypto_vault import StatelessCryptoVault, decrypt_from_token
from llm_shield_proxy.engines.masking import HmacVault, ScrubVault
from llm_shield_proxy.engines.pii_engine import PIIEngine, _scan_budget, _ScanBudget
from llm_shield_proxy.engines.vault import RedisVault, Vault
from llm_shield_proxy.observability.audit import AuditLogger
from tests.reference import request_shape_walk as reference_module
from tests.reference.refresh_request_shape_walk import LIVE_ENGINE_ATTRIBUTES, WALK_METHODS, WALK_MODULE_NAMES

# Names whose live value may change while the suite runs without the walks drifting apart.
_UNWATCHED = frozenset({"_CLEAN_REFERENCES", "_reference_memo", "_request_explicit_keys", "logger", "AuditLogger"})
# Engine methods the walk depends on besides the ones it reaches directly.
_WATCHED_ENGINE = tuple(WALK_METHODS) + tuple(
    name for name in LIVE_ENGINE_ATTRIBUTES if name != "_global_strict_profile"
) + ("_request_text_spans", "detect_key_spans")

_MAX_REPORTED = 12


# -- statistics ----------------------------------------------------------------------------


@dataclass
class Stats:
    compared: int = 0
    skipped: Counter = field(default_factory=Counter)
    differences: List[str] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def skip(self, reason: str) -> None:
        with self.lock:
            self.skipped[reason] += 1

    def summary(self) -> str:
        skipped = ", ".join(f"{reason}: {count}" for reason, count in sorted(self.skipped.items())) or "none"
        return (
            f"request walk shadow: {self.compared} calls compared, "
            f"{sum(self.skipped.values())} skipped ({skipped}), {len(self.differences)} differences"
        )


stats = Stats()


# -- safe descriptions -------------------------------------------------------------------

# Object keys shown in a path: lower-case field names only. Anything else (an email used as a
# key, a key-shaped string) is shown by its position.
_SHOWN_KEY = re.compile(r"[a-z_][a-zA-Z_]{0,40}")


def _key_label(key: Any, position: int) -> str:
    if isinstance(key, str) and _SHOWN_KEY.fullmatch(key):
        return "." + key
    return f".{{key #{position}}}"


def _type_name(value: Any) -> str:
    return type(value).__name__


def _same_json(a: Any, b: Any) -> Optional[bool]:
    try:
        return orjson.dumps(a) == orjson.dumps(b)
    except (TypeError, orjson.JSONEncodeError):
        return None


def describe_differences(a: Any, b: Any, path: str = "$", out: Optional[List[str]] = None) -> List[str]:
    """Where `a` (live) and `b` (reference) differ: paths, types and sizes, never values."""
    out = [] if out is None else out
    if len(out) >= _MAX_REPORTED:
        return out
    if type(a) is not type(b):
        out.append(f"{path}: {_type_name(a)} vs {_type_name(b)}")
    elif isinstance(a, dict):
        keys_a, keys_b = list(a), list(b)
        if keys_a != keys_b:
            only_a = sum(1 for k in keys_a if k not in b)
            only_b = sum(1 for k in keys_b if k not in a)
            if only_a or only_b:
                out.append(f"{path}: keys differ ({only_a} only in live, {only_b} only in reference)")
            else:
                out.append(f"{path}: same keys in a different order")
        for position, key in enumerate(keys_a):
            if key in b:
                describe_differences(a[key], b[key], path + _key_label(key, position), out)
    elif isinstance(a, (list, tuple)):
        if len(a) != len(b):
            out.append(f"{path}: {_type_name(a)} of {len(a)} vs {len(b)} items")
        for index, (x, y) in enumerate(zip(a, b)):
            describe_differences(x, y, f"{path}[{index}]", out)
    elif isinstance(a, str):
        if a != b:
            out.append(f"{path}: str differs (length {len(a)} vs {len(b)})")
    elif a != b and not (isinstance(a, float) and a != a and b != b):
        out.append(f"{path}: {_type_name(a)} differs")
    return out


def equal_exactly(a: Any, b: Any) -> bool:
    """Equal values of equal types with keys in the same order, at every level."""
    same = _same_json(a, b)
    if same is not None:
        return same
    return not describe_differences(a, b)


# -- vaults --------------------------------------------------------------------------------

_VAULT_FIELDS = frozenset(
    {
        "tenant_id", "session_id", "virtual_key_id", "synthetic", "original_to_token", "token_to_original",
        "type_counters", "max_token_length", "one_way_original_to_token", "_one_way_tokens", "_reserved_tokens",
        "_lock", "save_callback", "max_entries", "_token_prefixes", "_indexed_map", "_indexed_size",
        "_sorted_tokens",
    }
)
_REDIS_VAULT_FIELDS = _VAULT_FIELDS | {"_client", "_redis_key", "_ttl"}


class CannotCopy(Exception):
    """A vault the shadow cannot copy faithfully; the call is skipped with this reason."""


def _copy_vault_state(source: Vault, target: Vault) -> None:
    with source._lock:
        target.synthetic = source.synthetic
        target.original_to_token = dict(source.original_to_token)
        target.token_to_original = dict(source.token_to_original)
        target.type_counters = dict(source.type_counters)
        target.max_token_length = source.max_token_length
        target.one_way_original_to_token = dict(source.one_way_original_to_token)
        target._one_way_tokens = set(source._one_way_tokens)
        target._reserved_tokens = set(source._reserved_tokens)
        target.max_entries = source.max_entries


def _fake_redis_types() -> Tuple[type, type]:
    from tests.fake_redis import FakeRedisServer, FakeSyncRedis

    return FakeRedisServer, FakeSyncRedis


def copy_vault(vault: Any) -> Any:
    """A vault that behaves as `vault` does now and shares nothing with it."""
    kind = type(vault)
    if vault is None:
        return None
    if kind is Vault:
        if set(vars(vault)) - _VAULT_FIELDS:
            raise CannotCopy("vault with extra attributes")
        clone = Vault(vault.tenant_id, vault.session_id, vault.virtual_key_id, synthetic=vault.synthetic)
        _copy_vault_state(vault, clone)
        return clone
    if kind is RedisVault:
        if set(vars(vault)) - _REDIS_VAULT_FIELDS:
            raise CannotCopy("vault with extra attributes")
        server_type, client_type = _fake_redis_types()
        if type(vault._client) is not client_type or type(vault._client.server) is not server_type:
            raise CannotCopy(f"redis vault on {type(vault._client).__name__}")
        source = vault._client.server
        server = server_type()
        with source.lock:
            if vault._redis_key in source.hashes:
                server.hashes[vault._redis_key] = dict(source.hashes[vault._redis_key])
            if vault._redis_key in source.strings:
                server.strings[vault._redis_key] = source.strings[vault._redis_key]
        clone = RedisVault(server.sync_client(), vault._redis_key, vault._ttl, vault.session_id, vault.virtual_key_id)
        clone.tenant_id = vault.tenant_id
        _copy_vault_state(vault, clone)
        return clone
    if kind is StatelessCryptoVault:
        if set(vars(vault)) != {"_context", "type_counters", "_one_way"}:
            raise CannotCopy("vault with extra attributes")
        clone = object.__new__(StatelessCryptoVault)
        clone._context = vault._context
        clone.type_counters = dict(vault.type_counters)
        clone._one_way = dict(vault._one_way)
        return clone
    if kind in (ScrubVault, HmacVault):
        if set(vars(vault)) != {"type_counters"}:
            raise CannotCopy("vault with extra attributes")
        clone = object.__new__(kind)
        clone.type_counters = dict(vault.type_counters)
        return clone
    raise CannotCopy(f"vault kind {kind.__name__}")


def _items(mapping: Dict[Any, Any]) -> List[Tuple[Any, Any]]:
    return list(mapping.items())


def vault_state(vault: Any) -> Dict[str, Any]:
    """Everything a later request can observe of a vault, in comparable form."""
    if vault is None:
        return {}
    if isinstance(vault, Vault):
        state: Dict[str, Any] = {
            "original_to_token": _items(vault.original_to_token),
            "token_to_original": _items(vault.token_to_original),
            "one_way_original_to_token": _items(vault.one_way_original_to_token),
            "one_way_tokens": sorted(vault._one_way_tokens),
            "reserved_tokens": sorted(vault._reserved_tokens),
            "type_counters": _items(vault.type_counters),
            "max_token_length": vault.max_token_length,
        }
        if isinstance(vault, RedisVault):
            state["redis_hash"] = _items(vault._client.server.hashes.get(vault._redis_key, {}))
        return state
    if isinstance(vault, StatelessCryptoVault):
        return {"type_counters": _items(vault.type_counters), "one_way": _items(vault._one_way)}
    return {"type_counters": _items(vault.type_counters)}


def _vault_key(vault: Any) -> Any:
    """What identifies the store a vault writes to, for the overlap check."""
    if isinstance(vault, RedisVault):
        return ("redis", id(getattr(vault._client, "server", vault._client)), vault._redis_key)
    return ("vault", id(vault))


def _decrypted(value: Any, context: bytes) -> Any:
    """`value` with every encrypted stand-in replaced by what it decrypts to.

    The crypto vault draws a random nonce per token, so the same value gives a different token
    on every call; what a token stands for is what both walks must agree on.
    """
    if isinstance(value, str):
        if crypto_vault.TOKEN_PREFIX not in value:
            return value
        return StatelessCryptoVault.TOKEN_REGEX.sub(
            lambda m: "[ENC:" + decrypt_from_token(m.group(0), context) + "]", value
        )
    if isinstance(value, dict):
        return {_decrypted(k, context): _decrypted(v, context) for k, v in value.items()}
    if isinstance(value, list):
        return [_decrypted(item, context) for item in value]
    return value


# -- the reference run --------------------------------------------------------------------

_live_call: contextvars.ContextVar[Optional["_Call"]] = contextvars.ContextVar("shadow_live_call", default=None)
_reference_audit: contextvars.ContextVar[Optional[List[Tuple[Any, ...]]]] = contextvars.ContextVar(
    "shadow_reference_audit", default=None
)


@dataclass
class _Call:
    audit: List[Tuple[Any, ...]] = field(default_factory=list)
    overlapped: bool = False


class _ReferenceAudit:
    """AuditLogger as the reference walk sees it: records are kept, never written."""

    @staticmethod
    def log_unmapped_blob(**record: Any) -> None:
        records = _reference_audit.get()
        if records is not None:
            records.append(tuple(sorted(record.items())))


class _DropInReference(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return _reference_audit.get() is None


_drop_filter = _DropInReference()
_filtered_loggers: set = set()
_loggers_seen = [0]


def _silence_loggers() -> None:
    _loggers_seen[0] = len(logging.Logger.manager.loggerDict)
    names = [n for n in logging.Logger.manager.loggerDict if n.startswith(("llm_shield_proxy", "tests.reference"))]
    for name in names:
        if name not in _filtered_loggers:
            logger = logging.getLogger(name)
            logger.addFilter(_drop_filter)
            _filtered_loggers.add(name)


def _budget_copy(budget: Optional[_ScanBudget]) -> Optional[_ScanBudget]:
    if budget is None:
        return None
    clone = _ScanBudget()
    clone._limit = budget._limit
    clone.spent = budget.spent
    clone.allowed = Counter(budget.allowed)
    return clone


@dataclass
class Outcome:
    result: Any = None
    error: Optional[BaseException] = None
    audit: List[Tuple[Any, ...]] = field(default_factory=list)
    budget: Optional[Tuple[int, Dict[str, int]]] = None


def run_reference(
    engine: Any,
    payload: Any,
    vault: Any,
    active_profile: Any = None,
    depth: int = 0,
    max_depth: int = 20,
    budget: Optional[_ScanBudget] = None,
    walk_class: Optional[type] = None,
) -> Outcome:
    """The reference walk on `payload`, isolated from everything the live walk can see."""
    outcome = Outcome()
    if _loggers_seen[0] != len(logging.Logger.manager.loggerDict):
        _silence_loggers()
    walk = (walk_class or reference_module.RequestShapeWalk)(engine)

    def go() -> None:
        _scan_budget.set(budget)
        scan_cache._scope.set(None)
        vault_module._new_values_ctx.set(None)
        _live_call.set(None)
        _reference_audit.set(outcome.audit)
        try:
            outcome.result = walk.redact_payload(payload, vault, active_profile, depth, max_depth)
        except Exception as error:  # noqa: BLE001 - compared with the live walk's
            outcome.error = error
        if budget is not None:
            outcome.budget = (budget.spent, dict(budget.allowed))

    contextvars.copy_context().run(go)
    return outcome


def compare(live: Outcome, reference: Outcome, live_vault: Any, reference_vault: Any, audit_seen: bool) -> List[str]:
    """The differences between two outcomes, described without values."""
    problems: List[str] = []
    if (live.error is None) != (reference.error is None):
        which = "live" if live.error is not None else "reference"
        error = live.error or reference.error
        problems.append(f"only the {which} walk raised {type(error).__name__}")
    elif live.error is not None and reference.error is not None:
        if type(live.error) is not type(reference.error):
            problems.append(f"raised {type(live.error).__name__} vs {type(reference.error).__name__}")
        elif str(live.error) != str(reference.error):
            problems.append(f"{type(live.error).__name__} message differs")
    else:
        a, b = live.result, reference.result
        if isinstance(live_vault, StatelessCryptoVault):
            a, b = _decrypted(a, live_vault._context), _decrypted(b, reference_vault._context)
        if not equal_exactly(a, b):
            problems += ["output " + d for d in describe_differences(a, b)] or ["output differs"]
    state_a, state_b = vault_state(live_vault), vault_state(reference_vault)
    for name in state_a:
        if not equal_exactly(state_a[name], state_b.get(name)):
            size_a = len(state_a[name]) if isinstance(state_a[name], list) else 1
            size_b = len(state_b[name]) if isinstance(state_b.get(name), list) else 1
            problems.append(f"vault {name} differs ({size_a} vs {size_b} entries)")
    if live.budget is not None and reference.budget is not None and live.budget != reference.budget:
        problems.append("scan budget charged differently")
    if audit_seen and live.audit != reference.audit:
        problems.append(f"unmapped-blob audit records differ ({len(live.audit)} vs {len(reference.audit)})")
    return problems


# -- the hook ------------------------------------------------------------------------------

_original_redact_payload: Optional[Callable[..., Any]] = None
_original_audit: Optional[Any] = None
_signature: Optional[inspect.Signature] = None
_engine_snapshot: Dict[str, Any] = {}
_module_snapshot: Dict[str, Any] = {}
_in_flight: Dict[Any, List[_Call]] = {}
_in_flight_lock = threading.Lock()
_test_label: List[str] = [""]


def _live_audit(**record: Any) -> None:
    call = _live_call.get()
    if call is not None:
        call.audit.append(tuple(sorted(record.items())))
    assert _original_audit is not None
    _original_audit.__func__(**record)


_live_audit_wrapper = staticmethod(_live_audit)


def _skip_reason(engine: Any) -> Optional[str]:
    """Why this call cannot be compared faithfully, or None."""
    if not isinstance(engine, PIIEngine):
        return "engine is not a PIIEngine"
    for name in _WATCHED_ENGINE:
        if name in vars(engine) or getattr(type(engine), name, None) is not _engine_snapshot[name]:
            return f"test patched PIIEngine.{name}"
    for name, value in _module_snapshot.items():
        current = getattr(live_module, name, None)
        if current is not value:
            return f"test patched pii_engine.{name}"
        if name in WALK_MODULE_NAMES and isinstance(value, (dict, set, list)):
            if value != getattr(reference_module, name):
                return f"test changed pii_engine.{name}"
    return None


def _shadow_redact_payload(self: Any, *args: Any, **kwargs: Any) -> Any:
    original = _original_redact_payload
    assert original is not None and _signature is not None
    if _live_call.get() is not None or _reference_audit.get() is not None:
        return original(self, *args, **kwargs)
    reason = _skip_reason(self)
    try:
        bound = _signature.bind(self, *args, **kwargs)
    except TypeError:
        reason = reason or "call does not match the signature"
    if reason is not None:
        stats.skip(reason)
        return original(self, *args, **kwargs)
    bound.apply_defaults()
    arguments = dict(bound.arguments)
    payload, vault = arguments["payload"], arguments["vault"]

    key = _vault_key(vault)
    call = _Call()
    with _in_flight_lock:
        others = _in_flight.setdefault(key, [])
        if others:
            call.overlapped = True
            for other in others:
                other.overlapped = True
        others.append(call)
    try:
        try:
            reference_vault = copy_vault(vault)
            reference_payload = copy.deepcopy(payload)
        except CannotCopy as error:
            stats.skip(str(error))
            return original(self, *args, **kwargs)
        except Exception as error:  # noqa: BLE001
            stats.skip(f"input not copyable ({type(error).__name__})")
            return original(self, *args, **kwargs)
        live_budget = _scan_budget.get()
        reference_budget = _budget_copy(live_budget)
        audit_seen = AuditLogger.__dict__.get("log_unmapped_blob") is _live_audit_wrapper

        live = Outcome(audit=call.audit)
        token = _live_call.set(call)
        try:
            live.result = original(self, *args, **kwargs)
        except Exception as error:  # noqa: BLE001 - raised again below
            live.error = error
        finally:
            _live_call.reset(token)
        if live_budget is not None:
            live.budget = (live_budget.spent, dict(live_budget.allowed))
    finally:
        with _in_flight_lock:
            _in_flight[key].remove(call)
            if not _in_flight[key]:
                del _in_flight[key]

    if call.overlapped:
        stats.skip("vault used by another call at the same time")
    else:
        reference = run_reference(
            self, reference_payload, reference_vault, arguments["active_profile"], arguments["depth"],
            arguments["max_depth"], reference_budget,
        )
        problems = compare(live, reference, vault, reference_vault, audit_seen)
        with stats.lock:
            stats.compared += 1
            if problems:
                stats.differences.append(f"{_test_label[0]}: " + "; ".join(problems))
        if problems:
            raise AssertionError(
                "the request walk differs from tests/reference/request_shape_walk.py: " + "; ".join(problems)
            ) from live.error
    if live.error is not None:
        raise live.error
    return live.result


def install() -> None:
    """Wraps PIIEngine.redact_payload for the rest of the process (see `uninstall`)."""
    global _original_redact_payload, _original_audit, _signature
    if _original_redact_payload is not None:
        return
    _original_redact_payload = PIIEngine.__dict__["redact_payload"]
    _signature = inspect.signature(_original_redact_payload)
    for name in _WATCHED_ENGINE:
        _engine_snapshot[name] = getattr(PIIEngine, name, None)
    _engine_snapshot["redact_payload"] = _shadow_redact_payload
    for name in dir(reference_module):
        value = getattr(reference_module, name)
        if name in WALK_MODULE_NAMES or getattr(live_module, name, None) is value:
            if name not in _UNWATCHED:
                _module_snapshot[name] = getattr(live_module, name, None)
    reference_module.AuditLogger = _ReferenceAudit  # type: ignore[attr-defined]
    _original_audit = AuditLogger.__dict__["log_unmapped_blob"]
    AuditLogger.log_unmapped_blob = _live_audit_wrapper  # type: ignore[method-assign]
    PIIEngine.redact_payload = _shadow_redact_payload  # type: ignore[method-assign]
    _silence_loggers()


def uninstall() -> None:
    global _original_redact_payload
    if _original_redact_payload is None:
        return
    if PIIEngine.__dict__.get("redact_payload") is _shadow_redact_payload:
        PIIEngine.redact_payload = _original_redact_payload  # type: ignore[method-assign]
    if AuditLogger.__dict__.get("log_unmapped_blob") is _live_audit_wrapper:
        AuditLogger.log_unmapped_blob = _original_audit  # type: ignore[method-assign]
    _original_redact_payload = None


def set_current_test(label: str) -> None:
    _test_label[0] = label
