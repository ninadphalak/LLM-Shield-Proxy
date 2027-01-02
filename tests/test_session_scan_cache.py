"""The per-session scan cache (SCAN_CACHE_ENABLED) sends the provider the same bytes.

A coding agent sends the whole conversation again on every turn, and the proxy scanned every
string of it again. With the cache on, a request with X-Session-ID reuses where the detectors
found something in a string this session already sent (offsets and type names only) and mints
every value through the live vault, as a scan would. Each test compares what the stub provider
received with the cache on and off, byte for byte, or checks one rule of the cache.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import re
import types
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import guard_router, main
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import crypto_vault, scan_cache
from llm_shield_proxy.engines import pii_engine as pii_module
from llm_shield_proxy.engines.pii_engine import CompiledProfile, pii_engine
from llm_shield_proxy.engines.vault import RedisVaultStore, VaultStore
from llm_shield_proxy.observability.audit import AuditLogger
from tests.fake_redis import FakeRedisServer

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
KEY_A, KEY_B = "vk-cache-a", "vk-cache-b"
AWS = "AK" + "IA" + "Q4IV4ZSFS22U95W1"
TOOLS = [{"type": "function", "function": {"name": "read_file", "description": "Read a file in the workspace.",
                                           "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}}}]

client = TestClient(app)


def _email(i: int) -> str:
    return f"dev.{i}.owner" + "@example.com"


def _hex(i: int, n: int = 40) -> str:
    return hashlib.sha256(str(i).encode()).hexdigest()[:n]


def _tool_result(i: int) -> str:
    """One file a coding agent read: source, config, lock file, git log, CSV, stack trace."""
    kind = i % 6
    if kind == 0:
        return f'def load_user_{i}(db):\n    """Owner: {_email(i)}. Ticket TCK-{100000 + i}."""\n    return db.get({i})\n'
    if kind == 1:
        return f"database:\n  host: 10.0.{i}.12\n  password: {_hex(i, 24)}Zq\naws_access_key_id: {AWS}\n"
    if kind == 2:
        return f'"node_modules/pkg-{i}": {{"version": "1.{i}.0", "integrity": "sha512-{_hex(i, 64)}"}}\n' * 3
    if kind == 3:
        return f"commit {_hex(i)}\nAuthor: Dev {i} <{_email(i)}>\nDate: Mon Dec {1 + i % 28} 10:00:00 2026\n\n    fix: retry {i}\n"
    if kind == 4:
        return f"name,phone,ssn\nMia Wong,+1 415 555 01{i % 100:02d},219-09-{1000 + i}\nPaid with 4111 1111 1111 1111\n"
    return f"Traceback (most recent call last):\n  File \"/home/dev{i}/app.py\", line {i}\nConnectionError: 192.168.{i}.7 refused\n"


def _session(turns: int = 40) -> list:
    """The body of each turn of a growing coding-agent session (OpenAI chat with tool calls)."""
    history: list = [
        {"role": "system", "content": "You are a coding agent. Use the tools to read and edit files in the repository."},
        {"role": "user", "content": f"The tests fail since the last merge. Find out why. Contact {_email(999)}."},
    ]
    bodies = []
    for t in range(1, turns + 1):
        call = {"id": f"call_{t}", "type": "function",
                "function": {"name": "read_file", "arguments": json.dumps({"path": f"src/file_{t}.py"})}}
        history += [{"role": "assistant", "content": None, "tool_calls": [call]},
                    {"role": "tool", "tool_call_id": f"call_{t}", "content": _tool_result(t)}]
        last = {"role": "user", "content": f"Step {t}: continue. Write to {_email(t + 500)} if you are blocked."}
        bodies.append({"model": "gpt-4o", "tools": TOOLS, "messages": [*history, last]})
    return bodies


def _echo(request):
    import httpx

    body = json.loads(request.content)
    text = body.get("params", body)["messages"][-1]["content"]
    return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]})


class _CountingOs:
    """os, with a counter for os.urandom, so STATELESS_CRYPTO nonces repeat between runs."""

    def __init__(self) -> None:
        self.n = 0

    def __getattr__(self, name):
        return getattr(os, name)

    def urandom(self, size: int) -> bytes:
        self.n += 1
        return self.n.to_bytes(size, "big")


@pytest.fixture(autouse=True)
def proxy(monkeypatch, httpx_mock):
    for name, value in {
        "VALID_VIRTUAL_KEYS": f"{KEY_A},{KEY_B}", "_valid_virtual_keys_set": frozenset({KEY_A, KEY_B}),
        "UPSTREAM_BASE_URL": "https://api.openai.com", "UPSTREAM_API_KEY": "sk-proxy-global-key",
        "OPENAI_API_KEY": None, "SHIELD_FAILURE_MODE": "FAIL_CLOSED", "ENABLE_FINOPS_METERING": False,
        "ENABLE_RESPONSE_PII_REDACTION": False, "ENABLE_RETRY_FAILOVER": False, "ENABLE_BLAST_RADIUS_LIMITS": False,
        "ENABLE_CANARY_TRIPWIRE": False, "ENABLE_WATERMARKING": False, "ENABLE_AGENT_BREAKER": False,
        "SHIELD_WATERMARK_SECRET": "test-watermark-secret-" + "0" * 16, "UNMAPPED_BLOB_POLICY": "warn",
        "ENABLE_TIER2_ENTROPY": True, "REDACTION_ALLOW_VALUES": "", "REDACTION_DISABLED_TYPES": "",
        "SCAN_CACHE_ENABLED": True, "SCAN_CACHE_MAX_BYTES": 32 * 1024 * 1024,
    }.items():
        monkeypatch.setattr(settings, name, value)
    monkeypatch.setattr(crypto_vault, "get_crypto_dek", lambda: b"k" * 32)
    monkeypatch.setattr(crypto_vault, "os", _CountingOs())
    monkeypatch.setattr(scan_cache, "cache", scan_cache.ScanCache())
    _use_store(monkeypatch, VaultStore())
    httpx_mock.add_callback(_echo, method="POST", url=OPENAI_CHAT, is_reusable=True, is_optional=True)
    return httpx_mock


def _use_store(monkeypatch, store) -> None:
    monkeypatch.setattr(main, "vault_store", store)
    monkeypatch.setattr(guard_router, "vault_store", store)


def _redis_store(server: FakeRedisServer) -> RedisVaultStore:
    store = RedisVaultStore("redis://fake")
    store._sync_client = server.sync_client()  # type: ignore[assignment]
    store._async_client = server.async_client()  # type: ignore[assignment]
    return store


def _headers(session="s-1", mode="STRUCTURAL_TAG", key=KEY_A) -> dict:
    headers = {"Authorization": f"Bearer {key}", "X-Shield-Masking-Mode": mode}
    return {**headers, "X-Session-ID": session} if session else headers


def _post(httpx_mock, body, headers) -> tuple:
    """(status, the body the provider received or None, the client's reply)."""
    before = len(httpx_mock.get_requests())
    response = client.post("/v1/chat/completions", headers=headers, json=body)
    sent = httpx_mock.get_requests()[before:]
    return response.status_code, sent[-1].content if sent else None, response.content


def _replay(monkeypatch, httpx_mock, steps, *, cache_on, store=VaultStore, before_step=None) -> list:
    """Every step (body, headers) through a fresh store and a fresh cache."""
    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", cache_on)
    monkeypatch.setattr(scan_cache, "cache", scan_cache.ScanCache())
    monkeypatch.setattr(crypto_vault, "os", _CountingOs())
    _use_store(monkeypatch, store())
    results = []
    for index, (body, headers) in enumerate(steps):
        if before_step is not None:
            before_step(index)
        results.append(_post(httpx_mock, body, headers))
    return results


def _same_with_cache_on_and_off(monkeypatch, httpx_mock, steps, **kwargs) -> list:
    on = _replay(monkeypatch, httpx_mock, steps, cache_on=True, **kwargs)
    hits = scan_cache.cache.hits
    off = _replay(monkeypatch, httpx_mock, steps, cache_on=False, **kwargs)
    assert scan_cache.cache.hits == 0 and not scan_cache.cache._entries
    for index, (with_cache, without) in enumerate(zip(on, off)):
        assert with_cache == without, f"step {index} differs with the cache on"
    return [hits, on]


# T1, T2: the same bytes in every masking mode and vault; the cache is used.


@pytest.mark.parametrize(
    "mode,redis",
    [("STRUCTURAL_TAG", False), ("STRUCTURAL_TAG", True), ("SYNTHETIC", False), ("SYNTHETIC", True),
     ("HMAC", False), ("SCRUB", False), ("STATELESS_CRYPTO", False)],
)
def test_a_40_turn_session_reaches_the_provider_unchanged(monkeypatch, proxy, mode, redis):
    store = (lambda: _redis_store(FakeRedisServer())) if redis else VaultStore
    steps = [(body, _headers(f"corpus-{mode}", mode)) for body in _session(40)]

    hits, on = _same_with_cache_on_and_off(monkeypatch, proxy, steps, store=store)

    assert all(status == 200 for status, _sent, _reply in on)
    assert hits > 500, "later turns did not reuse the scans of earlier ones"
    sent = b"".join(body for _status, body, _reply in on)
    assert _email(3).encode() not in sent and AWS.encode() not in sent
    if mode in ("STRUCTURAL_TAG", "SYNTHETIC", "STATELESS_CRYPTO"):
        assert _email(540).encode() in on[-1][2], "the reply was not restored"


def test_the_first_request_records_no_hit_and_the_same_request_again_only_hits(proxy):
    body = _session(3)[-1]
    _post(proxy, body, _headers())
    assert scan_cache.cache.hits == 0 and scan_cache.cache.misses > 0
    misses = scan_cache.cache.misses
    _post(proxy, body, _headers())
    assert scan_cache.cache.misses == misses and scan_cache.cache.hits == misses


# T3: a change to what detection depends on gives new keys; the old result is not served.


def _custom_pattern(monkeypatch):
    old = pii_engine._global_strict_profile
    profile = CompiledProfile(name=old.name, tier1_patterns=[*old.tier1_patterns, ("TICKET", re.compile(r"TCK-\d{6}"))],
                              tier3_ner_entities=set(old.tier3_ner_entities))
    monkeypatch.setattr(pii_engine, "_global_strict_profile", profile)


def _role(monkeypatch, role: dict) -> None:
    monkeypatch.setattr(settings, "_flattened_policies", types.MappingProxyType({KEY_A: role, KEY_B: {}}))
    monkeypatch.setattr(settings, "_policies_loaded", True)


CHANGES = {
    "allow values": lambda mp: mp.setattr(settings, "REDACTION_ALLOW_VALUES", _email(12)),
    "disabled types": lambda mp: mp.setattr(settings, "REDACTION_DISABLED_TYPES", "EMAIL"),
    "entropy off": lambda mp: mp.setattr(settings, "ENABLE_TIER2_ENTROPY", False),
    "entropy length": lambda mp: mp.setattr(settings, "SHANNON_MIN_LENGTH", 100),
    "syntax hashes": lambda mp: mp.setattr(settings, "SYNTAX_HASHES", "keep"),
    "custom pattern": _custom_pattern,
    "role disabled types": lambda mp: _role(mp, {"REDACTION_DISABLED_TYPES": "IP_ADDRESS"}),
}


@pytest.mark.parametrize("change", sorted(CHANGES))
def test_a_settings_or_policy_change_is_not_served_from_the_cache(monkeypatch, proxy, change):
    # The session's hashes are replaced, so the entropy changes show in what is sent.
    monkeypatch.setattr(settings, "SYNTAX_HASHES", "redact")
    body = _session(12)[-1]
    patcher = pytest.MonkeyPatch()

    def change_before_the_second_request(index):
        if index == 0:
            patcher.undo()
        else:
            CHANGES[change](patcher)

    try:
        _hits, on = _same_with_cache_on_and_off(
            monkeypatch, proxy, [(body, _headers()), (body, _headers())], before_step=change_before_the_second_request
        )
    finally:
        patcher.undo()
    assert on[0][1] != on[1][1], "the change had no effect on what the provider received"


# T3: a settings reload while a request of the session is in its walk, then undone. A string
# scanned after the reload must not be stored under the key made before it.

TOKEN = "Zq8Xw2Lp9Rt4Yv7K" + "mN3bH6cJ"
MID_WALK = {
    "disabled types": ("REDACTION_DISABLED_TYPES", "", "EMAIL", _email(7)),
    "entropy": ("ENABLE_TIER2_ENTROPY", True, False, TOKEN),
    "allow values": ("REDACTION_ALLOW_VALUES", "", _email(7), _email(7)),
}


@pytest.mark.parametrize("change", sorted(MID_WALK))
def test_a_reload_during_a_walk_is_not_served_after_it_is_undone(monkeypatch, proxy, change):
    name, before, during, value = MID_WALK[change]
    real = pii_module.PIIEngine.detect_spans

    def reload_after_the_first_string(self, text, *args, **kwargs):
        spans = real(self, text, *args, **kwargs)
        if text.startswith("You are a coding agent"):
            setattr(settings, name, during)  # what the config watcher's settings.reload() does
        return spans

    def undo_the_change_before_the_second_request(index):
        setattr(settings, name, before)
        monkeypatch.setattr(pii_module.PIIEngine, "detect_spans", reload_after_the_first_string if index == 0 else real)

    monkeypatch.setattr(settings, name, before)
    body = {"model": "gpt-4o", "messages": [
        {"role": "system", "content": "You are a coding agent working in a repository; be brief."},
        {"role": "user", "content": f"Send the build report to {_email(7)} with the token {TOKEN} when it passes."},
    ]}
    steps = [(body, _headers()), (body, _headers())]
    _hits, on = _same_with_cache_on_and_off(monkeypatch, proxy, steps, before_step=undo_the_change_before_the_second_request)
    assert value.encode() in on[0][1], "the change did not reach the walk"
    assert value.encode() not in on[1][1]


@pytest.mark.parametrize("change", sorted(MID_WALK))
def test_a_reload_during_a_walk_closes_the_cache_for_the_rest_of_the_request(monkeypatch, proxy, change):
    """The first copy of a string is stored before the reload; the second copy, after it, must
    be scanned with the new settings, not served from the entry made before."""
    name, during, before, value = MID_WALK[change]  # from the looser setting to the stricter one
    real = pii_module.PIIEngine.detect_spans
    repeated = f"Send the build report to {_email(7)} with the token {TOKEN} when it passes."

    def reload_after_the_middle_string(self, text, *args, **kwargs):
        spans = real(self, text, *args, **kwargs)
        if text.startswith("Between the two copies"):
            setattr(settings, name, during)
        return spans

    def start_each_run_with_the_old_setting(_index):
        setattr(settings, name, before)

    monkeypatch.setattr(settings, name, before)
    monkeypatch.setattr(pii_module.PIIEngine, "detect_spans", reload_after_the_middle_string)
    body = {"model": "gpt-4o", "messages": [
        {"role": "user", "content": repeated},
        {"role": "user", "content": "Between the two copies the configuration file is saved."},
        {"role": "user", "content": repeated},
    ]}
    _hits, on = _same_with_cache_on_and_off(monkeypatch, proxy, [(body, _headers())], before_step=start_each_run_with_the_old_setting)
    # The first copy may be replaced too: a value found later in the request is replaced everywhere in it.
    assert on[0][1].count(value.encode()) <= 1, "the second copy was not scanned with the new setting"


def test_a_settings_reload_closes_the_open_scope_for_good(monkeypatch):
    from llm_shield_proxy.core.config import _global_settings

    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", True)
    original = vars(_global_settings)
    with scan_cache.session_scope(KEY_A, "s-1", pii_engine.get_profile(KEY_A), "STRUCTURAL_TAG"):
        scope = scan_cache.current()
        assert scope is not None and scope.unchanged()
        try:
            # settings.reload() replaces every value in one piece.
            object.__setattr__(_global_settings, "__dict__", {**original, "SYNTAX_HASHES": "redact"})
            assert not scope.unchanged()
        finally:
            object.__setattr__(_global_settings, "__dict__", original)
        assert not scope.unchanged(), "a closed scope opened again"


# T3 (NER), T10: a stand-in NER model.


np = None


class _FakeNer:
    """Tokenizer and model in one: each word in NAMES is a PERSON. `fail` makes the next run raise."""

    NAMES = {"Waylon", "Smithers"}

    def __init__(self) -> None:
        self.fail = False
        self.labels: list = []

    def encode(self, text):
        words = [(m.start(), m.end()) for m in re.finditer(r"\w+", text)]
        self.labels = [[0.0, 1.0] if text[a:b] in self.NAMES else [1.0, 0.0] for a, b in words]
        return types.SimpleNamespace(ids=[1] * len(words), attention_mask=[1] * len(words), offsets=words)

    def get_inputs(self):
        return [types.SimpleNamespace(name="input_ids"), types.SimpleNamespace(name="attention_mask")]

    def run(self, _outputs, _inputs):
        if self.fail:
            self.fail = False
            raise RuntimeError("inference failed")
        return [np.array([self.labels])]


@pytest.fixture
def ner(monkeypatch):
    global np
    np = pytest.importorskip("numpy")  # the engine's NER step needs it; not a test dependency
    fake = _FakeNer()
    monkeypatch.setattr(pii_engine, "_onnx_session", fake)
    monkeypatch.setattr(pii_engine, "_tokenizer", fake)
    return fake


NAME_TEXT = "Please ask Waylon Smithers about the failing build in module seven today."


def _chat(text: str) -> dict:
    return {"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}


def test_a_role_that_turns_ner_off_is_not_served_names_from_the_cache(monkeypatch, proxy, ner):
    patcher = pytest.MonkeyPatch()

    def role_turns_ner_off_before_the_second_request(index):
        if index == 0:
            patcher.undo()
        else:
            _role(patcher, {"ENABLE_TIER3_ONNX_NER": False})

    steps = [(_chat(NAME_TEXT), _headers()), (_chat(NAME_TEXT), _headers())]
    try:
        _hits, on = _same_with_cache_on_and_off(monkeypatch, proxy, steps, before_step=role_turns_ner_off_before_the_second_request)
    finally:
        patcher.undo()
    assert b"Smithers" not in on[0][1] and b"Smithers" in on[1][1]


# T10: a failed NER inference is not stored, so the next identical request runs NER again.


def test_a_failed_ner_inference_is_not_repeated_from_the_cache(monkeypatch, proxy, ner):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")  # FAIL_CLOSED refuses the first request
    ner.fail = True
    _status, first, _reply = _post(proxy, _chat(NAME_TEXT), _headers())
    _status, second, _reply = _post(proxy, _chat(NAME_TEXT), _headers())

    assert b"Smithers" in first, "the stand-in model did not fail"
    assert b"Smithers" not in second
    _status, third, _reply = _post(proxy, _chat(NAME_TEXT), _headers())
    assert third == second and scan_cache.cache.hits > 0


# T4: an expired session vault; the cached spans are minted again into the new vault.


def test_an_expired_memory_vault_gets_the_same_tokens_as_without_the_cache(monkeypatch, proxy):
    import llm_shield_proxy.engines.vault as vault_module

    late = types.SimpleNamespace(time=lambda: __import__("time").time() + 10 * settings.SESSION_TTL_SECONDS)

    def expire_before_the_second_request(index):
        monkeypatch.setattr(vault_module, "time", late if index == 1 else __import__("time"))

    bodies = _session(6)
    steps = [(bodies[-1], _headers()), (bodies[-1], _headers())]
    _hits, on = _same_with_cache_on_and_off(monkeypatch, proxy, steps, before_step=expire_before_the_second_request)
    assert _email(506).encode() in on[1][2]


def test_an_expired_redis_vault_gets_the_same_tokens_as_without_the_cache(monkeypatch, proxy):
    servers: list = []

    def store():
        servers.append(FakeRedisServer())
        return _redis_store(servers[-1])

    def expire_before_the_second_request(index):
        if index == 1:
            server = servers[-1]
            with server.lock:
                server.hashes.clear()
                server.strings.clear()

    body = _session(6)[-1]
    steps = [(body, _headers()), (body, _headers())]
    hits, on = _same_with_cache_on_and_off(monkeypatch, proxy, steps, store=store, before_step=expire_before_the_second_request)
    assert hits > 0 and _email(506).encode() in on[1][2]


# T5: the vault cap refuses at the same turn.


def test_the_vault_cap_refuses_at_the_same_turn(monkeypatch, proxy):
    monkeypatch.setattr(settings, "VAULT_MAX_ENTRIES_PER_SESSION", 12)
    steps = [(body, _headers()) for body in _session(14)]

    _hits, on = _same_with_cache_on_and_off(monkeypatch, proxy, steps)
    statuses = [status for status, _sent, _reply in on]
    assert 200 in statuses and 413 in statuses


# T6: a hit charges the scan budget as a scan would.


def test_a_request_past_the_scan_budget_is_refused_with_the_cache_warm(monkeypatch, proxy):
    body = _session(10)[-1]
    spent: list = []
    charge = pii_module._ScanBudget.charge

    def recording_charge(self, characters):
        charge(self, characters)
        spent.append(self.spent)

    monkeypatch.setattr(pii_module._ScanBudget, "charge", recording_charge)
    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", False)
    assert _post(proxy, body, _headers("measure"))[0] == 200
    needed = max(spent)

    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", True)
    assert _post(proxy, body, _headers())[0] == 200
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", needed - 1)
    status, sent, reply = _post(proxy, body, _headers())
    assert status == 413 and sent is None and b"scan_budget_exceeded" in reply
    assert scan_cache.cache.hits > 0
    monkeypatch.setattr(settings, "PAYLOAD_MAX_SCAN_CHARS", needed)
    assert _post(proxy, body, _headers())[0] == 200


# T7: one session never hits another session's or another key's entries.


@pytest.mark.parametrize(
    "other",
    [_headers("s-2"), _headers("s-1", key=KEY_B),
     {"Authorization": "Bearer sk-proj-client-two", "X-Session-ID": "s-2", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}],
    ids=["other session", "other key", "byok other session"],
)
def test_another_session_or_key_records_no_hit(proxy, other):
    first = {"Authorization": "Bearer sk-proj-client-one", "X-Session-ID": "s-1", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
    body = _session(4)[-1]
    _post(proxy, body, first if other["Authorization"].startswith("Bearer sk-proj") else _headers())
    assert scan_cache.cache._entries

    _post(proxy, body, other)
    assert scan_cache.cache.hits == 0


# T8: the cache holds digests, offsets, type names and counts; no value and no token.


def test_the_cache_holds_no_value_and_no_token(monkeypatch, proxy, caplog):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", _email(6))
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        for body in _session(8):
            _post(proxy, body, _headers())
    [vault] = main.vault_store._sessions.values()
    values = list(vault.original_to_token) + [_email(6)]
    tokens = list(vault.token_to_original)
    assert len(values) > 10 and tokens

    entries = scan_cache.cache._entries
    assert entries
    for key, (offsets, types_, allowed, size, used) in entries.items():
        assert isinstance(key, bytes) and len(key) == 32
        assert type(offsets) is bytes and len(offsets) == 8 * len(types_)
        assert all(t in pii_engine.entity_types for t in types_)
        assert all(t in pii_engine.entity_types and type(n) is int for t, n in allowed)
        assert type(size) is int and type(used) is float
    dump = repr(entries) + caplog.text + json.dumps(events, default=str)
    leaked = [text for text in values + tokens if text in dump]
    assert not leaked


# T9: the off switches and the bound.


def test_the_cache_is_off_by_default():
    from llm_shield_proxy.core.config import Settings

    assert Settings.model_fields["SCAN_CACHE_ENABLED"].default is False


@pytest.mark.parametrize(
    "global_on,role,max_bytes,stored",
    [(False, None, 1 << 20, False), (True, {"SCAN_CACHE_ENABLED": False}, 1 << 20, False),
     (False, {"SCAN_CACHE_ENABLED": True}, 1 << 20, True), (True, None, 0, False), (True, None, 1 << 20, True)],
    ids=["off", "off for the role", "on for the role only", "zero bytes", "on"],
)
def test_the_switches_decide_whether_anything_is_stored(monkeypatch, proxy, global_on, role, max_bytes, stored):
    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", global_on)
    monkeypatch.setattr(settings, "SCAN_CACHE_MAX_BYTES", max_bytes)
    if role is not None:
        _role(monkeypatch, role)
    body = _session(4)[-1]
    assert _post(proxy, body, _headers())[0] == 200
    assert bool(scan_cache.cache._entries) is stored


def test_a_small_bound_holds_and_evicted_sessions_are_unchanged(monkeypatch, proxy):
    monkeypatch.setattr(settings, "SCAN_CACHE_MAX_BYTES", 2500)
    body = _session(8)[-1]
    steps = [(body, _headers(f"s-{n}")) for n in (1, 2, 3, 1)]
    first_keys: list = []
    evicted: list = []

    def check(index):
        entries = scan_cache.cache._entries
        assert scan_cache.cache.size <= 2500
        if settings.SCAN_CACHE_ENABLED and index == 1:
            first_keys.extend(entries)
        if settings.SCAN_CACHE_ENABLED and index == 3:
            evicted.append(not set(first_keys) & set(entries))

    _same_with_cache_on_and_off(monkeypatch, proxy, steps, before_step=check)
    assert first_keys and evicted == [True]


def test_entries_unused_for_the_session_ttl_are_not_served(monkeypatch, proxy):
    clock = [1000.0]
    monkeypatch.setattr(scan_cache, "_now", lambda: clock[0])
    body = _session(3)[-1]
    _post(proxy, body, _headers())
    clock[0] += settings.SESSION_TTL_SECONDS + 1
    _post(proxy, body, _headers())
    assert scan_cache.cache.hits == 0


@pytest.mark.parametrize("spans,counts", [(0, 0), (1, 0), (3, 1), (10, 0), (100, 2)])
def test_the_accounted_size_covers_the_memory_an_entry_takes(monkeypatch, spans, counts):
    import tracemalloc

    cache = scan_cache.ScanCache()
    names = sorted(pii_engine.entity_types)
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        for i in range(5000):
            cache.put(os.urandom(32), tuple((10**6 + i + 40 * j, 10**6 + i + 40 * j + 20, names[j % 9]) for j in range(spans)),
                      tuple((names[j], 1000 + j) for j in range(counts)))
        used = tracemalloc.get_traced_memory()[0] - before
    finally:
        tracemalloc.stop()
    assert used <= cache.size * 1.01


# T11: concurrent requests of one session.


def test_concurrent_requests_of_one_session_send_the_same_bytes(monkeypatch, proxy):
    body = _session(20)[-1]
    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", False)
    reference = _post(proxy, body, _headers())
    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", True)

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _n: client.post("/v1/chat/completions", headers=_headers(), json=body), range(8)))

    assert [r.status_code for r in results] == [200] * 8
    assert all(request.content == reference[1] for request in proxy.get_requests()[1:])
    assert len(proxy.get_requests()) == 9 and scan_cache.cache.hits + scan_cache.cache.misses > 0
    cache = scan_cache.cache
    assert cache.size == sum(entry[3] for entry in cache._entries.values())


# T12: the paths the cache leaves alone.


def test_requests_without_a_session_id_store_nothing(proxy):
    body = _session(4)[-1]
    _post(proxy, body, _headers(session=None))
    _post(proxy, body, _headers(session=None))
    assert not scan_cache.cache._entries and scan_cache.cache.hits == 0


def test_the_fail_open_fallback_does_not_use_the_cache(monkeypatch, proxy):
    def broken(*_args, **_kwargs):
        raise RuntimeError("engine fault")

    monkeypatch.setattr(pii_engine, "redact_payload", broken)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    body = _session(4)[-1]
    steps = [(body, _headers()), (body, _headers())]
    hits, on = _same_with_cache_on_and_off(monkeypatch, proxy, steps)
    assert [status for status, _s, _r in on] == [200, 200] and hits == 0


def test_a_json_rpc_body_on_the_stateless_branch_does_not_use_the_cache(proxy):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": _session(4)[-1]}
    for _ in range(2):
        assert _post(proxy, body, _headers())[0] == 200
    assert not scan_cache.cache._entries and scan_cache.cache.hits == 0


@pytest.mark.parametrize("mode", ["SCRUB", "HMAC"])
def test_a_json_rpc_body_under_scrub_or_hmac_takes_the_normal_walk_and_the_cache(monkeypatch, proxy, mode):
    body = {**_session(4)[-1], "jsonrpc": "2.0"}
    steps = [(body, _headers(mode=mode)), (body, _headers(mode=mode))]
    hits, on = _same_with_cache_on_and_off(monkeypatch, proxy, steps)
    assert [status for status, _s, _r in on] == [200, 200] and hits > 0


def test_the_guard_route_does_not_use_the_cache(proxy):
    for _ in range(2):
        response = client.post("/v1/guard/redact", headers=_headers(), json={"texts": [_tool_result(3)]})
        assert response.status_code == 200
    assert not scan_cache.cache._entries


def test_the_mcp_route_does_not_use_the_cache(monkeypatch, httpx_mock):
    from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
    from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

    class Policy(BasePolicyResolver):
        async def resolve_policy(self, virtual_key: str) -> dict:
            return {"allowed_tools": ["write_note"], "blocked_tools": []}

    upstream = "http://93.184.216.34/mcp"
    httpx_mock.add_callback(lambda request: __import__("httpx").Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}}),
                            url=upstream, is_reusable=True)
    app.dependency_overrides[get_mcp_policy_resolver] = lambda: Policy()
    try:
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "write_note", "arguments": {"note": _tool_result(3)}}}
        headers = {"X-Shield-Virtual-Key": KEY_A, "X-Shield-Upstream-URL": upstream, "X-Session-ID": "s-1"}
        for _ in range(2):
            assert client.post("/v1/mcp", headers=headers, json=call).status_code == 200
    finally:
        app.dependency_overrides.pop(get_mcp_policy_resolver, None)
    assert not scan_cache.cache._entries


# T13: every setting detection reads is part of the cache key.


def test_every_setting_the_detectors_read_is_in_the_fingerprint(monkeypatch):
    from llm_shield_proxy.core.config import DynamicSettingsProxy

    read: set = set()
    real = DynamicSettingsProxy.__getattr__

    def recording(self, name):
        read.add(name)
        return real(self, name)

    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", _email(1))
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "IP_ADDRESS")
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)
    texts = [_tool_result(i) for i in range(12)] + [f"sha256:{_hex(1, 64)} and commit {_hex(2)} by {_email(1)}"]
    texts.append("host 2001:db8::1 of 12345678Z")
    texts.append("redis://:Tr0ub" "4dor&3@cache")
    texts.append("DOB: 03/12/1980 at 742 Evergreen Terrace")
    texts.append("VAT number DE111111125")
    monkeypatch.setattr(DynamicSettingsProxy, "__getattr__", recording)
    for text in texts:
        pii_engine.detect_spans(text, pii_engine.get_profile(KEY_A))
    monkeypatch.setattr(DynamicSettingsProxy, "__getattr__", real)

    assert {
        "REDACTION_ALLOW_VALUES",
        "SYNTAX_HASHES",
        "SHANNON_MIN_LENGTH",
        "DETECT_EU_IDS",
        "DETECT_IPV6_ADDRESSES",
        "DETECT_PASSWORDS",
        "DETECT_DATES_OF_BIRTH",
        "DETECT_VAT_NUMBERS",
        "DETECT_POSTAL_ADDRESSES",
        "DETECT_EUROPEAN_ADDRESSES",
    } <= read, "the corpus missed a branch"
    assert read - {"PAYLOAD_MAX_SCAN_CHARS"} <= set(scan_cache.DETECTOR_SETTINGS)


@pytest.mark.parametrize("name", scan_cache.DETECTOR_SETTINGS)
def test_each_detector_setting_changes_the_fingerprint(monkeypatch, name):
    profile = pii_engine.get_profile(KEY_A)
    before = scan_cache._fingerprint(profile, "STRUCTURAL_TAG")
    monkeypatch.setattr(settings, name, f"changed-{getattr(settings, name)!r}")
    assert scan_cache._fingerprint(profile, "STRUCTURAL_TAG") != before


# T14: two replicas on one Redis, turns alternating.


def test_two_replicas_on_one_redis_send_the_same_bytes(monkeypatch, proxy):
    runs: list = []

    def replicas():
        server = FakeRedisServer()
        runs.append(([_redis_store(server), _redis_store(server)], [scan_cache.ScanCache(), scan_cache.ScanCache()]))
        return runs[-1][0][0]

    def alternate(index):
        stores, caches = runs[-1]
        _use_store(monkeypatch, stores[index % 2])
        monkeypatch.setattr(scan_cache, "cache", caches[index % 2])

    steps = [(body, _headers()) for body in _session(12)]
    _same_with_cache_on_and_off(monkeypatch, proxy, steps, store=replicas, before_step=alternate)
    stores, caches = runs[0]
    assert caches[0].hits > 0 and caches[1].hits > 0


# T15: REDACTION_ALLOW_VALUES counts in the audit record are the same on a hit.


def test_allowed_value_counts_are_the_same_on_a_hit(monkeypatch, proxy):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", f"{_email(3)}, {_email(9)}")
    body = _session(10)[-1]
    breakdowns = []
    for cache_on in (False, True, True):
        monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", cache_on)
        events: list = []
        with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
            assert _post(proxy, body, _headers(f"allow-{len(breakdowns) > 0}"))[0] == 200
        [record] = [event for event in events if event.get("event") == "PII_REDACTION_EVENT"]
        breakdowns.append(record["allowed_breakdown"])
    assert breakdowns[0] == {"EMAIL": 2} and breakdowns[0] == breakdowns[1] == breakdowns[2]
    assert scan_cache.cache.hits > 0
