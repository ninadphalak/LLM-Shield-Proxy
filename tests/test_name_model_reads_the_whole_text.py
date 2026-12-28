"""The local name model (Tier 3 ONNX) reads the whole text of a request, its last word included.

Through the proxy: a request goes in and a stub provider records what it receives. The model is
a stand-in that behaves like the real export: it takes at most 512 tokens and raises past that.
The Tier 3 CI job runs this file with numpy installed; tests/test_tier3_onnx_ner.py has the same
cases on the real model.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import random
import re
import sys
import types

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.core.startup_checks import StartupRefusal, check_before_serving
from llm_shield_proxy.engines import onnx_names
from llm_shield_proxy.engines.onnx_names import names_in
from llm_shield_proxy.engines.pii_engine import NameScanLimitExceeded, PIIEngine, pii_engine
from llm_shield_proxy.engines.vault import Vault

client = TestClient(app)
KEY = "vk-name-model"
MODEL_TOKENS = 512


class NameModel:
    """Tokenizer and model in one. Each word or punctuation mark is one token. Two or more
    capitalised words in a row are a name; one alone is not, so half a name is not found. `closing` adds [CLS] and [SEP], as BERT tokenizers do; `label_special` makes the
    model label those as names too, which a real model can."""

    CLS, SEP, WORD, NAME = 101, 102, 1, 2

    def __init__(self, closing: bool = True, label_special: bool = False) -> None:
        self.closing, self.label_special = closing, label_special
        self.sizes: list = []
        self.encoded: list = []

    def encode(self, text):
        self.encoded.append(len(text))
        found = [(m.start(), m.end()) for m in re.finditer(r"\w+|[^\w\s]", text)]
        ids = [self.NAME if text[start].isupper() else self.WORD for start, _end in found]
        special = [0] * len(ids)
        if self.closing:
            found = [(0, 0), *found, (0, 0)]
            ids, special = [self.CLS, *ids, self.SEP], [1, *special, 1]
        return types.SimpleNamespace(
            ids=ids, attention_mask=[1] * len(ids), offsets=found, special_tokens_mask=special
        )

    def get_inputs(self):
        return [types.SimpleNamespace(name="input_ids"), types.SimpleNamespace(name="attention_mask")]

    def run(self, _outputs, inputs):
        import numpy as np

        ids = inputs["input_ids"]
        self.sizes.append(ids.shape[1])
        if ids.shape[1] > MODEL_TOKENS:
            raise RuntimeError("the model takes 512 tokens")
        capital = ids == self.NAME
        named = np.zeros_like(capital)
        named[:, 1:] |= capital[:, 1:] & capital[:, :-1]
        named[:, :-1] |= capital[:, 1:] & capital[:, :-1]
        named |= self.label_special & (ids > 100)
        return [np.stack([~named, named], axis=2).astype(np.float32)]


@pytest.fixture
def provider(monkeypatch, httpx_mock):
    """Posts a chat message; returns (status, the text the provider received or None, the reply)."""
    pytest.importorskip("numpy")  # the `ner` extra
    for name, value in {
        "VALID_VIRTUAL_KEYS": KEY, "_valid_virtual_keys_set": frozenset({KEY}),
        "UPSTREAM_BASE_URL": "https://api.openai.com", "UPSTREAM_API_KEY": "sk-proxy-global-key",
        "SHIELD_FAILURE_MODE": "FAIL_CLOSED", "ENABLE_AGENT_BREAKER": False, "ENABLE_CANARY_TRIPWIRE": False,
        "REDACTION_DISABLED_TYPES": "", "ONNX_MAX_WINDOWS_PER_TEXT": 4,
    }.items():
        monkeypatch.setattr(settings, name, value)
    httpx_mock.add_response(
        json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]}, is_reusable=True, is_optional=True
    )

    def post(text: str) -> tuple:
        before = len(httpx_mock.get_requests())
        response = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {KEY}", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"},
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
        )
        sent = httpx_mock.get_requests()[before:]
        return response.status_code, json.loads(sent[-1].content)["messages"][0]["content"] if sent else None, response

    return post


def _use(monkeypatch, **how) -> NameModel:
    model = NameModel(**how)
    monkeypatch.setattr(pii_engine, "_onnx_session", model)
    monkeypatch.setattr(pii_engine, "_tokenizer", model)
    return model


HOW = [{}, {"closing": False}, {"label_special": True}]


# The last word of the text.


@pytest.mark.parametrize("how", HOW, ids=["closing token", "no closing token", "closing token labelled"])
@pytest.mark.parametrize("stop", ["", "."])
def test_a_name_that_ends_the_text_is_replaced(monkeypatch, provider, how, stop):
    _use(monkeypatch, **how)
    status, received, _reply = provider(f"please ask Ravi Kumar{stop}")
    assert (status, received) == (200, f"please ask [PERSON_1]{stop}")


@pytest.mark.parametrize("how", HOW, ids=["closing token", "no closing token", "closing token labelled"])
def test_text_without_a_name_is_sent_as_written(monkeypatch, provider, how):
    _use(monkeypatch, **how)
    assert provider("please ask the team")[:2] == (200, "please ask the team")


def test_added_tokens_end_a_name_and_are_never_part_of_one():
    offsets = [(0, 0), (1, 4), (5, 9), (0, 0), (0, 0)]
    special = [1, 0, 0, 1, 1]
    assert names_in([1, 1, 1, 1, 1], offsets, special) == [(1, 9)]
    assert names_in([1, 0, 0, 1, 1], offsets, special) == []
    assert names_in([0, 0, 1, 0, 0], offsets, special) == [(5, 9)]
    assert names_in([], []) == []


# A text longer than the model's input. ROOM words fit one window with [CLS] and [SEP]; each
# further window adds STEP words, so LONGEST words fit the four windows the fixture allows.

ROOM = MODEL_TOKENS - 2
STEP = ROOM - onnx_names.OVERLAP_TOKENS
LONGEST = ROOM + 3 * STEP


def _words(count: int, *names: tuple, stop: str = "") -> str:
    """`count` words, with each (position, name) of `names` written over the words there."""
    words = ["word"] * count
    for position, name in names:
        parts = name.split()
        words[position : position + len(parts)] = parts
    return " ".join(words) + stop


def test_every_name_in_a_long_text_is_replaced_and_nothing_else_changes(monkeypatch, provider):
    model = _use(monkeypatch)
    text = _words(LONGEST, (0, "Ann Lee"), (700, "Ravi Kumar"), (1200, "Mei Chen"), (LONGEST - 2, "Omar Haddad"))

    status, received, _reply = provider(text)

    assert status == 200
    tokens = re.findall(r"\[PERSON_\d+\]", received)
    assert len(set(tokens)) == 4
    for token, name in zip(tokens, ("Ann Lee", "Ravi Kumar", "Mei Chen", "Omar Haddad")):
        received = received.replace(token, name)
    assert received == text
    assert model.sizes == [MODEL_TOKENS] * 4


@pytest.mark.parametrize("how", HOW, ids=["closing token", "no closing token", "closing token labelled"])
@pytest.mark.parametrize("stop", ["", "."])
@pytest.mark.parametrize("words", [ROOM - 1, ROOM, ROOM + 1, ROOM + 2, ROOM + STEP, ROOM + STEP + 1, LONGEST - 1])
def test_a_name_that_ends_a_window_is_replaced(monkeypatch, provider, how, stop, words):
    _use(monkeypatch, **how)
    status, received, _reply = provider(_words(words, (words - 2, "Ravi Kumar"), stop=stop))
    assert (status, received) == (200, _words(words, (words - 2, "[PERSON_1]")).removesuffix(" word") + stop)


def test_a_name_across_a_window_edge_is_one_name(monkeypatch):
    pytest.importorskip("numpy")
    _use(monkeypatch)
    name = "Maria Ruiz"
    for position in [*range(STEP - 8, STEP + 8), *range(ROOM - 8, ROOM + 8), *range(2 * STEP - 8, 2 * STEP + 8)]:
        text = _words(1300, (position, name))
        at = text.index(name)
        assert pii_engine.detect_spans(text) == [(at, at + len(name), "PERSON", name)], position


def test_a_long_text_is_given_to_the_tokenizer_in_parts(monkeypatch):
    """The names found do not depend on where the parts are cut, and no part is long."""
    pytest.importorskip("numpy")
    monkeypatch.setattr(settings, "ONNX_MAX_WINDOWS_PER_TEXT", 64)
    text = _words(9000, *((position, "Ravi Kumar") for position in range(3, 8990, 7)))
    found = []
    for part in (1000, 16_384, len(text)):
        monkeypatch.setattr(onnx_names, "_PART_CHARS", part)
        model = _use(monkeypatch)
        found.append(pii_engine.detect_spans(text))
        assert max(model.encoded) <= part
        assert max(model.sizes) <= MODEL_TOKENS
    assert found[0] == found[1] == found[2]
    assert len(found[0]) == text.count("Ravi Kumar")


def test_a_text_that_fits_the_model_is_read_once_as_the_tokenizer_gave_it(monkeypatch, provider):
    model = _use(monkeypatch)
    assert provider(_words(ROOM, (5, "Ravi Kumar")))[0] == 200
    assert model.sizes == [MODEL_TOKENS] and len(model.encoded) == 1


# A text longer than the windows allowed.


def _over_the_limit() -> str:
    return _words(LONGEST + 1, (3, "Ravi Kumar"), (LONGEST - 1, "Omar Haddad"))


def test_a_text_past_the_limit_is_refused_under_fail_closed(monkeypatch, provider, caplog):
    caplog.set_level(logging.DEBUG)
    model = _use(monkeypatch)

    status, received, reply = provider(_over_the_limit())

    assert (status, received) == (413, None)
    assert model.sizes == []  # known from the token count: no window is read first
    error = reply.json()["error"]
    assert error["type"] == "scan_budget_exceeded"
    assert "ONNX_MAX_WINDOWS_PER_TEXT=4" in error["message"] and "PAYLOAD_MAX_SCAN_CHARS" not in error["message"]
    assert "4 windows of 512 tokens, 1,848 tokens in all; about 8,300 characters of English, 1,800 of Chinese" in error["message"]
    assert "ONNX_MAX_WINDOWS_PER_TEXT=4" in caplog.text
    for said in (reply.text, caplog.text):
        assert "Ravi" not in said and "Haddad" not in said


def test_a_text_past_the_limit_is_forwarded_with_a_warning_under_fail_open(monkeypatch, provider, caplog):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    model = _use(monkeypatch)

    status, received, _reply = provider(_over_the_limit())

    assert status == 200 and "Ravi" not in received
    assert len(model.sizes) == 4
    warned = [r for r in caplog.records if r.levelno == logging.WARNING and "ONNX_MAX_WINDOWS_PER_TEXT" in r.getMessage()]
    assert len(warned) == 1
    assert "Ravi" not in caplog.text and "Haddad" not in caplog.text


def test_the_guard_route_refuses_a_text_past_the_limit_and_names_the_setting(monkeypatch, caplog):
    pytest.importorskip("numpy")
    from llm_shield_proxy.api import guard_router

    guard_router._limit_log_last.clear()
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "ONNX_MAX_WINDOWS_PER_TEXT", 4)
    _use(monkeypatch)

    response = client.post(
        "/v1/guard/redact",
        headers={"X-Session-ID": "name-model", "Authorization": "Bearer dev-key"},
        json={"texts": ["short", _over_the_limit()]},
    )

    assert response.status_code == 413
    assert "ONNX_MAX_WINDOWS_PER_TEXT=4" in response.json()["error"]["message"]
    [line] = [r.getMessage() for r in caplog.records if "refused a request with 413" in r.getMessage()]
    assert "ONNX_MAX_WINDOWS_PER_TEXT is 4" in line and "PAYLOAD_MAX_SCAN_CHARS" not in line


def test_the_limit_is_a_scan_limit_on_every_route(monkeypatch):
    """Every request route answers ScanBudgetExceeded with 413 (test_scan_budget_holds_on_every_path.py)."""
    pytest.importorskip("numpy")
    from llm_shield_proxy.engines.pii_engine import ScanBudgetExceeded, scan_budget_error_message

    monkeypatch.setattr(settings, "ONNX_MAX_WINDOWS_PER_TEXT", 4)
    _use(monkeypatch)
    with pytest.raises(NameScanLimitExceeded) as raised:
        pii_engine.redact_text(_over_the_limit(), Vault(synthetic=False))
    assert isinstance(raised.value, ScanBudgetExceeded)
    assert "ONNX_MAX_WINDOWS_PER_TEXT=4" in scan_budget_error_message(raised.value.limit)
    assert "Ravi" not in str(raised.value)


def test_a_text_past_the_limit_is_not_refused_when_names_are_not_replaced(monkeypatch, provider):
    model = _use(monkeypatch)
    monkeypatch.setattr(settings, "REDACTION_DISABLED_TYPES", "PERSON")
    text = _over_the_limit()
    assert provider(text)[:2] == (200, text)
    assert model.sizes == []


def test_images_audio_and_files_past_the_limit_are_sent_as_before(monkeypatch, httpx_mock, provider):
    """The name model reads text. An encoded image, sound or PDF is not text, whatever its size."""
    model = _use(monkeypatch)
    data = base64.b64encode(random.Random(7).randbytes(60_000)).decode()
    content = [
        {"type": "input_audio", "input_audio": {"data": data, "format": "wav"}},
        {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{data}"}},
        {"type": "file", "file": {"filename": "plan.pdf", "file_data": f"data:application/pdf;base64,{data}"}},
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}},
    ]
    body = {"model": "gpt-4o", "messages": [{"role": "user", "content": content}]}
    response = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {KEY}"}, json=body)
    assert response.status_code == 200
    assert json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"] == content
    assert sum(model.sizes) < MODEL_TOKENS  # short fields such as the file name


def test_a_check_of_encoded_data_reads_only_what_fits_one_window(monkeypatch, caplog):
    pytest.importorskip("numpy")
    model = _use(monkeypatch)
    assert pii_engine.detect_spans(_words(ROOM + 1, (3, "Ravi Kumar")), formats_of_1_8=True) == []
    assert model.sizes == [] and not caplog.records
    assert [s[3] for s in pii_engine.detect_spans("ask Ravi Kumar", formats_of_1_8=True)] == ["Ravi Kumar"]


def test_a_reply_scanned_on_the_event_loop_gets_one_window(monkeypatch, caplog):
    pytest.importorskip("numpy")
    model = _use(monkeypatch)
    text = _words(ROOM + 1, (3, "Ravi Kumar"))

    async def scan():
        return pii_engine.detect_spans(text, metered=False)

    assert [span[3] for span in asyncio.run(scan())] == ["Ravi Kumar"]
    assert model.sizes == [MODEL_TOKENS]
    assert "event loop" in caplog.text and "Ravi" not in caplog.text


def test_the_tokenizer_file_cannot_cut_a_text_short():
    """A truncation length in tokenizer.json, or a fixed model input, sets the window instead."""

    class Tokenizer:
        truncation = {"max_length": 128}

        def no_truncation(self):
            self.truncation = None

    def session(*shape):
        return types.SimpleNamespace(get_inputs=lambda: [types.SimpleNamespace(shape=list(shape))])

    tokenizer = Tokenizer()
    assert onnx_names.window_size(session("batch", "sequence"), tokenizer) == 128
    assert tokenizer.truncation is None
    assert onnx_names.window_size(session("batch", "sequence"), tokenizer) == MODEL_TOKENS
    assert onnx_names.window_size(session(1, 256), tokenizer) == 256


# A model run that fails.


@pytest.fixture
def broken(monkeypatch):
    model = _use(monkeypatch)

    def fail(_outputs, _inputs):
        raise RuntimeError("cannot run on Ravi Kumar")

    monkeypatch.setattr(model, "run", fail)


def test_a_request_is_refused_when_the_model_fails_under_fail_closed(broken, provider, caplog):
    caplog.set_level(logging.DEBUG)
    status, received, reply = provider("please ask Ravi Kumar")
    assert (status, received) == (503, None)
    assert reply.json()["error"]["type"] == "dlp_failure"
    assert "ONNX_MODEL_PATH) failed (RuntimeError)" in caplog.text and "ENABLE_TIER3_ONNX_NER=false" in caplog.text
    assert "Ravi" not in caplog.text and "Ravi" not in reply.text


def test_a_request_goes_on_with_a_warning_when_the_model_fails_under_fail_open(monkeypatch, broken, provider, caplog):
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    status, received, _reply = provider("please ask Ravi Kumar at ravi@example.com")
    assert (status, received) == (200, "please ask Ravi Kumar at [EMAIL_1]")
    assert "NO name (PERSON) spans" in caplog.text and "Ravi" not in caplog.text


def test_an_mcp_call_is_not_forwarded_when_the_model_fails(monkeypatch, broken, httpx_mock):
    pytest.importorskip("numpy")
    from llm_shield_proxy.api.mcp_router import get_mcp_policy_resolver
    from llm_shield_proxy.security.tool_rbac import BasePolicyResolver

    class Policy(BasePolicyResolver):
        async def resolve_policy(self, virtual_key: str) -> dict:
            return {"allowed_tools": ["write_note"], "blocked_tools": []}

    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({KEY}))
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setitem(app.dependency_overrides, get_mcp_policy_resolver, lambda: Policy())
    response = TestClient(app, raise_server_exceptions=False).post(
        "/v1/mcp",
        headers={"X-Shield-Virtual-Key": KEY, "X-Shield-Upstream-URL": "http://93.184.216.34/mcp"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": "write_note", "arguments": {"note": "please ask Ravi Kumar"}}},
    )
    assert response.status_code >= 500 and "Ravi" not in response.text
    assert httpx_mock.get_requests() == []


def test_the_guard_route_refuses_when_the_model_fails(monkeypatch, broken):
    pytest.importorskip("numpy")
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    response = client.post(
        "/v1/guard/redact",
        headers={"X-Session-ID": "name-model", "Authorization": "Bearer dev-key"},
        json={"texts": ["please ask Ravi Kumar"]},
    )
    # The answer this route gives for every engine failure, the name service included.
    assert (response.status_code, response.json()["error"]["type"]) == (500, "redaction_error")
    assert "Ravi" not in response.text


def test_a_reply_is_read_on_when_the_model_fails(broken, caplog):
    """Reply text is never refused, on the event loop or off it."""
    assert pii_engine.detect_spans("please ask Ravi Kumar", metered=False) == []
    assert "NO name (PERSON) spans" in caplog.text


# A model that cannot be used at all.


def _engine_at(monkeypatch, path) -> PIIEngine:
    monkeypatch.setattr(settings, "ENABLE_TIER3_ONNX_NER", True)
    monkeypatch.setattr(settings, "ONNX_MODEL_PATH", str(path))
    return PIIEngine()


def test_start_up_refuses_a_model_that_cannot_be_used(monkeypatch, tmp_path):
    """The file is missing here, or the `ner` extra is: either way names could not be replaced."""
    engine = _engine_at(monkeypatch, tmp_path / "model.onnx")
    assert not engine.name_redaction_active
    monkeypatch.setattr("llm_shield_proxy.engines.pii_engine.pii_engine", engine)
    with pytest.raises(StartupRefusal) as refused:
        check_before_serving(settings)
    line = str(refused.value)
    assert "ONNX_MODEL_PATH" in line and "ENABLE_TIER3_ONNX_NER=false" in line and "\n" not in line


def test_start_up_goes_on_with_the_model_turned_off(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "ONNX_MODEL_PATH", str(tmp_path / "model.onnx"))
    assert PIIEngine().name_model_problem == ""  # ENABLE_TIER3_ONNX_NER is off
    monkeypatch.setattr(settings, "ENABLE_TIER3_ONNX_NER", True)
    monkeypatch.setattr(settings, "ONNX_MODEL_PATH", None)
    assert PIIEngine().name_model_problem == ""  # no model was named: the names-off warning says so


@pytest.mark.parametrize("fault", ["", "no tokenizer.json", "a third input"])
def test_a_model_is_tried_once_when_it_is_loaded(monkeypatch, tmp_path, fault):
    pytest.importorskip("numpy")
    model = NameModel()
    model.truncation = None
    model.get_inputs = lambda: [types.SimpleNamespace(name=name, shape=["b", "s"]) for name in ("input_ids", "attention_mask")]

    def tokenizer(_path):
        if fault == "no tokenizer.json":
            raise OSError("no such file")
        return model

    def run(_outputs, _inputs):
        raise ValueError("Required inputs (['token_type_ids']) are missing")

    if fault == "a third input":
        model.run = run
    options = types.SimpleNamespace(add_session_config_entry=lambda *_a: None)
    runtime = types.SimpleNamespace(InferenceSession=lambda *_a, **_k: model, SessionOptions=lambda: options)
    monkeypatch.setitem(sys.modules, "onnxruntime", runtime)
    monkeypatch.setitem(
        sys.modules, "tokenizers", types.SimpleNamespace(Tokenizer=types.SimpleNamespace(from_file=tokenizer))
    )
    engine = _engine_at(monkeypatch, tmp_path / "model.onnx")
    assert engine.name_redaction_active is (fault == "")
    assert bool(engine.name_model_problem) is (fault != "")


def test_start_up_does_not_also_say_that_names_are_off_by_default(monkeypatch, tmp_path, caplog):
    engine = _engine_at(monkeypatch, tmp_path / "model.onnx")
    assert engine.name_model_problem and "Name redaction is off" not in caplog.text


def test_the_redact_command_refuses_a_model_that_cannot_be_used(monkeypatch, tmp_path, capsys):
    from llm_shield_proxy import demo

    # The command raises the root logger to ERROR, which would hide later tests' warnings.
    monkeypatch.setattr(demo, "_quiet_logging", lambda: None)
    engine = _engine_at(monkeypatch, tmp_path / "model.onnx")
    monkeypatch.setattr("llm_shield_proxy.engines.pii_engine.pii_engine", engine)
    assert demo.redact_main(["We met with Maria Garcia."]) != 0
    out, err = capsys.readouterr()
    assert out == "" and str(tmp_path / "model.onnx") in err and "ONNX_MODEL_PATH" in err


def _assess(tmp_path, text="We met with Maria Garcia.") -> int:
    from llm_shield_proxy.cli import assess_main

    (tmp_path / "in.json").write_text(json.dumps([text]), encoding="utf-8")
    return assess_main(["--input", str(tmp_path / "in.json"), "--out", str(tmp_path / "out"), "--enable-tier3"])


def test_assess_refuses_a_model_that_cannot_be_used(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(settings, "ENABLE_TIER3_ONNX_NER", True)
    monkeypatch.setattr(settings, "ONNX_MODEL_PATH", str(tmp_path / "model.onnx"))
    assert _assess(tmp_path) == 2
    assert "ONNX_MODEL_PATH" in capsys.readouterr().err


def test_assess_says_when_no_name_model_is_set(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(settings, "NER_PLUGIN_URL", None)
    assert _assess(tmp_path) == 0
    assert "Names are not looked for" in capsys.readouterr().err


@pytest.mark.parametrize("fault,said", [("too long", "ONNX_MAX_WINDOWS_PER_TEXT=4"), ("broken", "(RuntimeError)")])
def test_assess_names_the_setting_when_a_text_cannot_be_read(monkeypatch, tmp_path, capsys, fault, said):
    pytest.importorskip("numpy")
    from llm_shield_proxy import assessment

    engine, model = PIIEngine(), NameModel()
    engine._onnx_session = engine._tokenizer = model
    if fault == "broken":
        monkeypatch.setattr(model, "get_inputs", lambda: (_ for _ in ()).throw(RuntimeError("Maria")))
    monkeypatch.setattr(assessment, "PIIEngine", lambda **_how: engine)
    monkeypatch.setattr(settings, "ONNX_MAX_WINDOWS_PER_TEXT", 4)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    assert _assess(tmp_path, _over_the_limit() if fault == "too long" else "ask Ravi Kumar") == 2
    [err] = [line for line in capsys.readouterr().err.splitlines() if line.startswith("Assessment failed")]
    assert said in err and "Ravi" not in err and "Maria" not in err


# Values beside a name, and stand-ins in a reply.


def test_a_key_or_an_ssn_joined_to_a_name_keeps_its_own_type(monkeypatch):
    pytest.importorskip("numpy")
    _use(monkeypatch)
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    for value, kind in ((key, "AWS_API_KEY"), ("219-09-9999", "SSN")):
        text = f"ask Maria Garcia-{value} now"
        found = {(entity, matched) for _s, _e, entity, matched in pii_engine.detect_spans(text)}
        assert found == {("PERSON", "Maria Garcia"), (kind, value)}


def test_the_audit_record_counts_a_key_joined_to_a_name_as_a_key(monkeypatch, provider, caplog):
    caplog.set_level(logging.INFO)
    _use(monkeypatch)
    assert provider("ask Maria Garcia-" + "AKIA" + "IOSFODNN7EXAMPLE now")[0] == 200
    records = [json.loads(r.getMessage()) for r in caplog.records if '"PII_REDACTION_EVENT"' in r.getMessage()]
    assert records[-1]["entity_breakdown"] == {"AWS_API_KEY": 1, "PERSON": 1}


def test_a_stand_in_inside_a_longer_word_of_a_reply_is_kept(monkeypatch):
    pytest.importorskip("numpy")
    from llm_shield_proxy.streaming.streaming import redact_model_originated_text

    _use(monkeypatch)
    vault = Vault(synthetic=False)
    vault.token_to_original["Robert Hale"] = "Maria Garcia"
    reply = "the post-Robert Hale era"
    assert redact_model_originated_text(reply, vault) == reply


# Where a long text is cut for the tokenizer.


def test_a_part_ends_at_white_space_or_never_before_a_combining_mark(monkeypatch):
    monkeypatch.setattr(onnx_names, "_PART_CHARS", 100)
    assert onnx_names._part_end("a" * 80 + " " + "b" * 80, 0) == 80
    assert onnx_names._part_end("a," * 200, 0) == 100
    marks = "a" * 90 + "\u093f" * 30 + "b" * 80
    assert onnx_names._part_end(marks, 0) == 89


def test_a_name_at_a_cut_in_text_without_spaces_is_whole(monkeypatch):
    """Two parts share characters where they meet inside a word."""
    pytest.importorskip("numpy")
    monkeypatch.setattr(settings, "ONNX_MAX_WINDOWS_PER_TEXT", 64)
    monkeypatch.setattr(onnx_names, "_PART_CHARS", 400)
    for shift in range(-20, 20):
        text = "ab," * 130 + "x" * (20 + shift) + ",Ravi,Kumar," + "ab," * 400
        monkeypatch.setattr(onnx_names, "_PART_CHARS", 10**9)
        _use(monkeypatch)
        whole = pii_engine._tokenizer.encode(text)
        monkeypatch.setattr(onnx_names, "_PART_CHARS", 400)
        ids: list = []
        offsets: list = []
        onnx_names._tokenize(pii_engine._tokenizer, text, 0, len(text), 10**6, ids, offsets)
        assert (ids, offsets) == (whole.ids[1:-1], whole.offsets[1:-1]), shift


# The inside of a long base64-like run, which the entropy tier does not read either.


def test_a_long_encoded_run_takes_no_windows_and_the_text_around_it_is_read(monkeypatch, provider):
    model = _use(monkeypatch)
    data = base64.b64encode(random.Random(3).randbytes(60_000)).decode()
    status, received, _reply = provider(f"please ask Ravi Kumar about {data} and tell Omar Haddad")
    assert status == 200
    assert "Ravi" not in received and "Haddad" not in received
    assert len(model.sizes) <= 2


def test_a_name_never_crosses_a_skipped_run():
    class Session:
        def get_inputs(self):
            return NameModel().get_inputs()

        def run(self, _outputs, inputs):
            import numpy as np

            return [np.stack([inputs["input_ids"] * 0, inputs["input_ids"] * 0 + 1], axis=2)]

    pytest.importorskip("numpy")
    names, whole = onnx_names.find_names(Session(), NameModel(), "aa bbbb cc", 4, skip=[(3, 7)])
    assert (names, whole) == ([(0, 2), (8, 10)], True)


# The scan cache.


def test_a_scan_that_stopped_at_the_limit_is_not_kept(monkeypatch, provider):
    from llm_shield_proxy.engines import scan_cache

    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    monkeypatch.setattr(settings, "SCAN_CACHE_ENABLED", True)
    monkeypatch.setattr(scan_cache, "cache", scan_cache.ScanCache())
    model = _use(monkeypatch)
    headers = {"Authorization": f"Bearer {KEY}", "X-Session-ID": "limit-cache", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}

    def runs(text: str) -> int:
        before = len(model.sizes)
        body = {"model": "gpt-4o", "messages": [{"role": "user", "content": text}]}
        assert client.post("/v1/chat/completions", headers=headers, json=body).status_code == 200
        return len(model.sizes) - before

    fits = _words(LONGEST, (3, "Ravi Kumar"))
    assert runs(fits) == 4 and runs(fits) == 0  # a full scan is kept
    assert runs(_over_the_limit()) == 4 and runs(_over_the_limit()) == 4


def test_the_window_limit_is_part_of_the_cache_key():
    from llm_shield_proxy.engines import scan_cache

    assert "ONNX_MAX_WINDOWS_PER_TEXT" in scan_cache.DETECTOR_SETTINGS
