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

import base64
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
from llm_shield_proxy.engines import request_walk as live_walk_module
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.crypto_vault import StatelessCryptoVault, decrypt_from_token
from llm_shield_proxy.engines.masking import HmacVault, ScrubVault
from llm_shield_proxy.engines.pii_engine import PIIEngine, _scan_budget, _ScanBudget, labeled_field_kind
from llm_shield_proxy.engines.request_walk import RequestWalk
from llm_shield_proxy.engines.vault import RedisVault, Vault
from llm_shield_proxy.observability.audit import AuditLogger
from tests.reference import request_shape_walk as reference_module
from tests.reference.refresh_request_shape_walk import LIVE_ENGINE_ATTRIBUTES, WALK_METHODS, WALK_MODULE_NAMES

# Names whose live value may change while the suite runs without the walks drifting apart.
_UNWATCHED = frozenset({"_CLEAN_REFERENCES", "_reference_memo", "_request_explicit_keys", "logger", "AuditLogger"})
# Engine methods the walk depends on besides the ones it reaches directly.
_WATCHED_ENGINE = tuple(WALK_METHODS) + tuple(
    name for name in LIVE_ENGINE_ATTRIBUTES if name not in ("_global_strict_profile", "entity_types")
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

    def verdict(self) -> Optional[str]:
        with self.lock:
            return session_verdict(self.compared, Counter(self.skipped))

    def calls(self) -> int:
        with self.lock:
            return self.compared + sum(self.skipped.values())

    def summary(self) -> str:
        """One line for the terminal summary. The CI step for the Redis tests greps pytest's
        output for a number followed by "passed" or "skipped", so those words never follow a
        number here."""
        return (
            f"request walk shadow: compared={self.compared}, "
            f"not compared={sum(self.skipped.values())} ({_reasons_text(self.skipped)}), "
            f"differences={len(self.differences)}"
        )


stats = Stats()

# A session with at least this many redact_payload calls must have compared most of them.
MIN_CALLS_FOR_VERDICT = 200


def _reasons_text(skipped: Counter) -> str:
    return ", ".join(f"{reason}: {count}" for reason, count in sorted(skipped.items())) or "none"


def session_verdict(compared: int, skipped: Counter) -> Optional[str]:
    """The line that fails the session when the comparison did not really run, else None.

    Fails when the shadow saw at least MIN_CALLS_FOR_VERDICT calls and compared none of them,
    or compared fewer than half of them. Runs with fewer calls (a single test file that
    patches the engine) are never failed here.
    """
    not_compared = sum(skipped.values())
    calls = compared + not_compared
    if calls < MIN_CALLS_FOR_VERDICT:
        return None
    if compared == 0:
        return (
            f"request walk shadow: the comparison did not run: calls={calls}, compared=0, "
            f"not compared={not_compared} ({_reasons_text(skipped)})"
        )
    if not_compared * 2 > calls:
        return (
            f"request walk shadow: more than half of the calls were not compared: calls={calls}, "
            f"compared={compared}, not compared={not_compared} ({_reasons_text(skipped)})"
        )
    return None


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
        if type(vault._client) is not client_type:
            raise CannotCopy(f"redis vault on {type(vault._client).__name__}")
        if type(vault._client.server) is not server_type:
            raise CannotCopy(f"redis vault on {type(vault._client.server).__name__}")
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


_BASE64_TEXT = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
_PREFIX_BYTES = {
    codec: crypto_vault.TOKEN_PREFIX.encode(codec) for codec in ("utf-8", "utf-16-le", "utf-16-be")
}


def _decrypted_text(text: str, context: bytes) -> str:
    return StatelessCryptoVault.TOKEN_REGEX.sub(lambda m: "[ENC:" + decrypt_from_token(m.group(0), context) + "]", text)


def _decrypted_base64(value: str, context: bytes) -> Optional[str]:
    """For base64 (or a base64 data: URI) whose bytes hold an encrypted stand-in: a description
    of it with each stand-in decrypted. The walk encodes redacted text back into base64."""
    prefix, _, payload = value.rpartition(",") if value[:5].lower() == "data:" else ("", "", value)
    compact = "".join(payload.split())
    if len(compact) < 16 or not _BASE64_TEXT.fullmatch(compact):
        return None
    try:
        raw = base64.b64decode(compact + "=" * (-len(compact) % 4), altchars=b"-_" if ("-" in compact or "_" in compact) else None)
    except ValueError:
        return None
    for codec, marker in _PREFIX_BYTES.items():
        if marker in raw:
            text = raw.decode(codec, errors="replace")
            return f"[base64 {prefix}] " + _decrypted_text(text, context)
    return None


def _decrypted(value: Any, context: bytes) -> Any:
    """`value` with every encrypted stand-in replaced by what it decrypts to.

    The crypto vault draws a random nonce per token, so the same value gives a different token
    on every call; what a token stands for is what both walks must agree on. A stand-in inside
    base64 (text the walk decoded, redacted and encoded again) is decrypted there too.
    """
    if isinstance(value, str):
        if crypto_vault.TOKEN_PREFIX in value:
            value = _decrypted_text(value, context)
        return _decrypted_base64(value, context) or value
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


# The copy never writes an audit record of its own, with or without the hook installed.
reference_module.AuditLogger = _ReferenceAudit  # type: ignore[attr-defined]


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


def _crypto_context(vault: Any) -> Optional[bytes]:
    return vault._context if isinstance(vault, StatelessCryptoVault) else None


def compare(
    live: Outcome,
    reference: Outcome,
    live_vault: Dict[str, Any],
    reference_vault: Dict[str, Any],
    audit_seen: bool,
    crypto_context: Optional[bytes] = None,
) -> List[str]:
    """The differences between two outcomes, described without values.

    `live_vault` and `reference_vault` are `vault_state()` of each vault after its walk.
    `crypto_context` is the stateless crypto vault's context, when that is the vault kind.
    """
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
        if crypto_context is not None:
            a, b = _decrypted(a, crypto_context), _decrypted(b, crypto_context)
        if not equal_exactly(a, b):
            problems += ["output " + d for d in describe_differences(a, b)] or ["output differs"]
    for name in live_vault:
        if not equal_exactly(live_vault[name], reference_vault.get(name)):
            size_a = len(live_vault[name]) if isinstance(live_vault[name], list) else 1
            size_b = len(reference_vault[name]) if isinstance(reference_vault.get(name), list) else 1
            problems.append(f"vault {name} differs ({size_a} vs {size_b} entries)")
    if live.budget is not None and reference.budget is not None and live.budget != reference.budget:
        problems.append("scan budget charged differently")
    if audit_seen and live.audit != reference.audit:
        problems.append(f"unmapped-blob audit records differ ({len(live.audit)} vs {len(reference.audit)})")
    return problems


@dataclass
class Case:
    """One live call and what a reference run of it needs, kept so it can be replayed."""

    payload: Any
    vault: Any  # a copy of the vault as it was before the live call; never walked itself
    budget: Optional[_ScanBudget]
    arguments: Tuple[Any, int, int]  # active_profile, depth, max_depth
    live: Outcome
    live_vault: Dict[str, Any]
    audit_seen: bool
    crypto_context: Optional[bytes]

    def check(self, walk_class: Optional[type] = None, engine: Any = None) -> List[str]:
        """The differences between the live call and the reference walk (`walk_class`) on it."""
        vault = copy_vault(self.vault)
        reference = run_reference(
            engine or live_module.pii_engine, copy.deepcopy(self.payload), vault, *self.arguments,
            budget=_budget_copy(self.budget), walk_class=walk_class,
        )
        return compare(self.live, reference, self.live_vault, vault_state(vault), self.audit_seen, self.crypto_context)


def live_walk() -> Callable[..., Any]:
    """PIIEngine.redact_payload without the shadow."""
    return _original_redact_payload or PIIEngine.__dict__["redact_payload"]


def run_live(
    engine: Any, payload: Any, vault: Any, active_profile: Any = None, depth: int = 0, max_depth: int = 20,
    call: Optional["_Call"] = None, walk: Optional[Callable[..., Any]] = None,
) -> Case:
    """Runs the live walk once and keeps what a comparison needs. Raises CannotCopy."""
    reference_vault = copy_vault(vault)
    reference_payload = copy.deepcopy(payload)
    live_budget = _scan_budget.get()
    reference_budget = _budget_copy(live_budget)
    call = call or _Call()
    audit_seen = AuditLogger.__dict__.get("log_unmapped_blob") is _live_audit_wrapper
    live = Outcome(audit=call.audit)
    token = _live_call.set(call)
    try:
        live.result = (walk or live_walk())(engine, payload, vault, active_profile, depth, max_depth)
    except Exception as error:  # noqa: BLE001 - kept for the comparison and raised by the caller
        live.error = error
    finally:
        _live_call.reset(token)
    if live_budget is not None:
        live.budget = (live_budget.spent, dict(live_budget.allowed))
    return Case(
        reference_payload, reference_vault, reference_budget, (active_profile, depth, max_depth), live,
        vault_state(vault), audit_seen, _crypto_context(vault),
    )


# -- the hook ------------------------------------------------------------------------------

_original_redact_payload: Optional[Callable[..., Any]] = None
_original_audit: Optional[Any] = None
_signature: Optional[inspect.Signature] = None
_engine_snapshot: Dict[str, Any] = {}
_NER_STATE = ("_onnx_session", "_tokenizer")
_ner_snapshot: Dict[str, Any] = {}
_module_snapshot: Dict[str, Any] = {}
_walk_snapshot: Dict[str, Any] = {}  # RequestWalk's methods and request_walk's names
_in_flight: Dict[Any, List[_Call]] = {}
_in_flight_lock = threading.Lock()
_test_label: List[str] = [""]


def _live_audit(**record: Any) -> None:
    call = _live_call.get()
    if call is not None:
        call.audit.append(tuple(sorted(record.items())))
    else:
        # A walk compared in the reference's place that writes through the live engine (a
        # changed copy of the live walk): its records are kept for the comparison, not written.
        records = _reference_audit.get()
        if records is not None:
            records.append(tuple(sorted(record.items())))
            return
    assert _original_audit is not None
    _original_audit.__func__(**record)


_live_audit_wrapper = staticmethod(_live_audit)


def _skip_reason(engine: Any) -> Optional[str]:
    """Why this call cannot be compared faithfully, or None."""
    if not isinstance(engine, PIIEngine):
        return "engine is not a PIIEngine"
    if live_module.settings.DOCUMENT_SCAN != "off":
        # PDF and Word documents are read before the walk (engines/document_scan.py), which
        # the copy predates; tests/test_documents_are_read.py covers that step.
        return "DOCUMENT_SCAN is on"
    for name in _NER_STATE:
        if getattr(engine, name, None) is not _ner_snapshot.get(name):
            # A test's stand-in model can keep state between calls (fail once, count runs):
            # the live and the reference walk would not see the same detector.
            return "test replaced the NER model"
    for name in _WATCHED_ENGINE:
        if name in vars(engine) or getattr(type(engine), name, None) is not _engine_snapshot[name]:
            return f"test patched PIIEngine.{name}"
    for name, value in _walk_snapshot.items():
        kind, _, attribute = name.partition(".")
        owner = RequestWalk if kind == "RequestWalk" else live_walk_module
        if getattr(owner, attribute, None) is not value:
            return f"test patched {name}"
    walk = vars(engine).get("_request_walk_instance")
    if walk is not None and (type(walk) is not RequestWalk or vars(walk).keys() - {"engine"}):
        return "test patched the engine's request walk"
    for name, value in _module_snapshot.items():
        current = getattr(live_module, name, None)
        if current is not value:
            return f"test patched pii_engine.{name}"
        if name in WALK_MODULE_NAMES and isinstance(value, (dict, set, list)):
            if value != getattr(reference_module, name):
                return f"test changed pii_engine.{name}"
    return None


def _holds_a_string(value: Any) -> bool:
    return isinstance(value, str) or (isinstance(value, list) and any(_holds_a_string(item) for item in value))


def _has_secret_field(payload: Any, depth: int = 0) -> bool:
    """Whether `payload` holds a string under a key named like a password or a key ("password",
    "api_token"). The live walk replaces such a value whole since the copy was made (see
    pii_engine.field_label), so the copy is not the reference for that call."""
    if depth > 64:
        return True
    if isinstance(payload, dict):
        return any(
            (labeled_field_kind(key) is not None and _holds_a_string(value)) or _has_secret_field(value, depth + 1)
            for key, value in payload.items()
        )
    if isinstance(payload, list):
        return any(_has_secret_field(value, depth + 1) for value in payload)
    return False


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
    if _has_secret_field(payload):
        stats.skip("a field named like a password or a key")
        return original(self, *args, **kwargs)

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
        case = run_live(
            self, payload, vault, arguments["active_profile"], arguments["depth"], arguments["max_depth"],
            call=call, walk=original,
        )
    except CannotCopy as error:
        stats.skip(str(error))
        return original(self, *args, **kwargs)
    except Exception as error:  # noqa: BLE001 - deepcopy of an unusual body
        stats.skip(f"input not copyable ({type(error).__name__})")
        return original(self, *args, **kwargs)
    finally:
        with _in_flight_lock:
            _in_flight[key].remove(call)
            if not _in_flight[key]:
                del _in_flight[key]

    live = case.live
    if call.overlapped:
        stats.skip("vault used by another call at the same time")
    else:
        problems = case.check(engine=self)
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
    for name in _NER_STATE:
        _ner_snapshot[name] = getattr(live_module.pii_engine, name, None)
    for name in dir(reference_module):
        value = getattr(reference_module, name)
        if name in WALK_MODULE_NAMES or getattr(live_module, name, None) is value:
            if name not in _UNWATCHED:
                _module_snapshot[name] = getattr(live_module, name, None)
    for name, value in vars(RequestWalk).items():
        if callable(value):
            _walk_snapshot[f"RequestWalk.{name}"] = value
    for name, value in vars(live_walk_module).items():
        if not name.startswith("__") and name != "logger" and not inspect.ismodule(value):
            _walk_snapshot[f"request_walk.{name}"] = value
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


def load_reference(source: str, name: str = "tests.reference.request_shape_walk_variant") -> Any:
    """A module built from `source`, a (changed) copy of the reference module's text.

    Its audit records go where the reference's do. Used to check that the comparison notices
    a change to the walk.
    """
    import types

    module = types.ModuleType(name)
    module.__file__ = reference_module.__file__
    exec(compile(source, f"<{name}>", "exec"), module.__dict__)  # nosec B102 - the repository's own test code
    module.AuditLogger = _ReferenceAudit  # type: ignore[attr-defined]
    return module
