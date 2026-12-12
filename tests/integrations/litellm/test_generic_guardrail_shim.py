"""The shim must fail closed, and must not become a cheaper way to reach the vault.

No LiteLLM and no Shield are needed: the shim is driven directly through FastAPI's
TestClient with its Shield transport stubbed. What is asserted here is the security
posture, not the HTTP plumbing -- a guardrail that returns ``NONE`` when it cannot
do its job is worse than an absent one, because the caller believes the data was
redacted.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[3]
SHIM_PATH = REPO_ROOT / "examples" / "integrations" / "litellm" / "litellm_guardrail_shim.py"

SHIM_KEY = "shim-key-for-tests"
ENDPOINT = "/beta/litellm_basic_guardrail_api"


def _load(monkeypatch, shim_key: str = SHIM_KEY, streaming: bool = False):
    """Loads a fresh copy of the shim with the environment it reads at import time."""
    monkeypatch.setenv("LITELLM_GUARDRAIL_SHIM_KEY", shim_key)
    monkeypatch.setenv("SHIELD_API_KEY", "shield-key-for-tests")
    monkeypatch.setenv("SHIELD_BASE_URL", "http://shield.invalid")
    monkeypatch.setenv("SHIM_STREAMING_REHYDRATION", "true" if streaming else "false")
    name = "litellm_guardrail_shim_under_test"
    spec = importlib.util.spec_from_file_location(name, SHIM_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _post(client, payload, key=SHIM_KEY):
    headers = {"x-api-key": key} if key is not None else {}
    return client.post(ENDPOINT, headers=headers, json=payload)


def _body(input_type="request", texts=None, call_id="call-1"):
    return {
        "texts": ["a@b.com"] if texts is None else texts,
        "input_type": input_type,
        "litellm_call_id": call_id,
    }


# --- authentication ---------------------------------------------------------


def test_missing_key_is_rejected(monkeypatch):
    module = _load(monkeypatch)
    assert _post(TestClient(module.app), _body(), key=None).status_code == 401


def test_wrong_key_is_rejected(monkeypatch):
    module = _load(monkeypatch)
    assert _post(TestClient(module.app), _body(), key="not-the-key").status_code == 401


def test_unset_shim_key_refuses_everything(monkeypatch):
    """An unset secret must never mean "open"."""
    module = _load(monkeypatch, shim_key="")
    assert _post(TestClient(module.app), _body(), key="").status_code == 401


# --- bounds -----------------------------------------------------------------


def test_too_many_texts_is_rejected(monkeypatch):
    module = _load(monkeypatch)
    texts = ["x"] * (module.MAX_TEXTS_PER_REQUEST + 1)
    assert _post(TestClient(module.app), _body(texts=texts)).status_code == 413


def test_oversized_payload_is_rejected(monkeypatch):
    module = _load(monkeypatch)
    texts = ["x" * (module.MAX_TOTAL_TEXT_CHARS + 1)]
    assert _post(TestClient(module.app), _body(texts=texts)).status_code == 413


def test_bounds_are_the_shields_defaults_and_never_above_them(monkeypatch):
    """Since 1.11.0 the shim accepts what the Shield's guard routes accept by default.
    A higher bound would only move the refusal to the Shield; a lower one refuses
    batches the Shield would take."""
    from llm_shield_proxy.core.config import Settings

    module = _load(monkeypatch)
    for name in ("GUARD_MAX_TEXTS_PER_REQUEST", "GUARD_MAX_TOTAL_TEXT_CHARS"):
        monkeypatch.delenv(name, raising=False)
    shield = Settings(_env_file=None)
    assert module.MAX_TEXTS_PER_REQUEST == shield.GUARD_MAX_TEXTS_PER_REQUEST == 4096
    assert module.MAX_TOTAL_TEXT_CHARS == shield.GUARD_MAX_TOTAL_TEXT_CHARS == 8_000_000


def test_a_batch_at_the_bounds_reaches_the_shield(monkeypatch):
    """4096 texts of 8,000,000 characters in all pass the shim; 1.10.0 refused 257."""
    module = _load(monkeypatch)
    seen = {}

    async def fake(path, session_id, payload):
        seen["texts"] = len(payload["texts"])
        return {"texts": payload["texts"]}

    monkeypatch.setattr(module, "_call_shield", fake)
    per_text = module.MAX_TOTAL_TEXT_CHARS // module.MAX_TEXTS_PER_REQUEST
    texts = ["x" * per_text] * module.MAX_TEXTS_PER_REQUEST
    texts[0] += "x" * (module.MAX_TOTAL_TEXT_CHARS - per_text * module.MAX_TEXTS_PER_REQUEST)
    assert sum(map(len, texts)) == module.MAX_TOTAL_TEXT_CHARS

    response = _post(TestClient(module.app), _body(texts=texts))
    assert response.status_code == 200
    assert response.json()["action"] == "NONE"
    assert seen["texts"] == 4096


# --- translation ------------------------------------------------------------


def test_request_side_redacts_via_the_redact_endpoint(monkeypatch):
    module = _load(monkeypatch)
    seen = {}

    async def fake(path, session_id, payload):
        seen.update(path=path, session=session_id, payload=payload)
        return {"texts": ["<EMAIL_ADDRESS>"]}

    monkeypatch.setattr(module, "_call_shield", fake)
    response = _post(TestClient(module.app), _body("request", ["a@b.com"], "call-1"))

    assert response.status_code == 200
    body = response.json()
    assert body["action"] == "GUARDRAIL_INTERVENED"
    assert body["texts"] == ["<EMAIL_ADDRESS>"]
    assert seen["path"] == "/v1/guard/redact"
    assert seen["session"] == "litellm-call-1"
    assert seen["payload"] == {"texts": ["a@b.com"]}


def test_response_side_restores_via_the_rehydrate_endpoint(monkeypatch):
    module = _load(monkeypatch)
    seen = {}

    async def fake(path, session_id, payload):
        seen.update(path=path, session=session_id)
        return {"texts": ["a@b.com"]}

    monkeypatch.setattr(module, "_call_shield", fake)
    body = _post(TestClient(module.app), _body("response", ["<EMAIL_ADDRESS>"], "call-2")).json()

    assert body["action"] == "GUARDRAIL_INTERVENED"
    assert body["texts"] == ["a@b.com"]
    assert seen["path"] == "/v1/guard/rehydrate"
    assert seen["session"] == "litellm-call-2"


def test_unchanged_texts_report_none(monkeypatch):
    module = _load(monkeypatch)

    async def fake(path, session_id, payload):
        return {"texts": ["nothing to redact"]}

    monkeypatch.setattr(module, "_call_shield", fake)
    body = _post(TestClient(module.app), _body("request", ["nothing to redact"])).json()

    assert body["action"] == "NONE"


# --- fail closed ------------------------------------------------------------


def test_shield_failure_blocks_rather_than_passing_through(monkeypatch):
    module = _load(monkeypatch)

    async def fake(path, session_id, payload):
        raise RuntimeError("connection refused")

    monkeypatch.setattr(module, "_call_shield", fake)
    body = _post(TestClient(module.app), _body()).json()

    assert body["action"] == "BLOCKED"
    assert "unreachable" in body["blocked_reason"]


@pytest.mark.parametrize("streaming", [False, True])
def test_a_shield_error_status_blocks_and_names_the_status(monkeypatch, caplog, streaming):
    """A Shield that answers 413 (a batch over its guard limits) is reachable: the
    request is blocked, and the client and the log get the status, not "unreachable"."""
    import httpx

    module = _load(monkeypatch, streaming=streaming)

    async def fake(path, session_id, payload):
        request = httpx.Request("POST", "http://shield.invalid" + path)
        response = httpx.Response(413, request=request)
        raise httpx.HTTPStatusError("413", request=request, response=response)

    monkeypatch.setattr(module, "_call_shield", fake)
    with caplog.at_level("WARNING", logger="llm_shield.litellm_guardrail_shim"):
        body = _post(TestClient(module.app), _body("response" if streaming else "request")).json()

    assert body["action"] == "BLOCKED"
    assert body["blocked_reason"] == "LLM Shield returned 413; blocking the request."
    assert "returned 413" in caplog.text


def test_missing_call_id_blocks(monkeypatch):
    """Without a call id the reply cannot be restored, so placeholders must not be promised."""
    module = _load(monkeypatch)
    body = _post(TestClient(module.app), _body(call_id=None)).json()

    assert body["action"] == "BLOCKED"
    assert "litellm_call_id" in body["blocked_reason"]


def test_overlong_call_id_blocks(monkeypatch):
    module = _load(monkeypatch)
    body = _post(TestClient(module.app), _body(call_id="c" * (module.MAX_SESSION_ID_CHARS + 1))).json()
    assert body["action"] == "BLOCKED"


@pytest.mark.parametrize(
    "bad",
    [
        {"texts": "not-a-list"},
        {"texts": ["only-one", "two"]},
        {"texts": [1, 2]},
        {},
    ],
)
def test_unusable_shield_payload_blocks(monkeypatch, bad):
    module = _load(monkeypatch)

    async def fake(path, session_id, payload):
        return bad

    monkeypatch.setattr(module, "_call_shield", fake)
    assert _post(TestClient(module.app), _body()).json()["action"] == "BLOCKED"


# --- streaming restoration --------------------------------------------------


def test_streaming_is_off_by_default(monkeypatch):
    """A holdback on a non-streaming response withholds a tail nothing ever flushes.

    LiteLLM's request body carries no "am I streaming" field, so this cannot be
    inferred -- only configured, alongside `streaming_transform_mode: incremental_diff`.
    """
    module = _load(monkeypatch)
    seen = []

    async def fake(path, session_id, payload):
        seen.append(path)
        return {"texts": ["a@b.com"]}

    monkeypatch.setattr(module, "_call_shield", fake)
    body = _post(TestClient(module.app), _body("response", ["<EMAIL_ADDRESS>"])).json()

    assert seen == ["/v1/guard/rehydrate"]
    assert body["stream_holdback_chars"] is None


def test_streaming_returns_the_restored_text_and_the_withheld_length(monkeypatch):
    """Two calls per round: the stream call gives the withheld length, the complete call
    gives the restored text. LiteLLM emits the text minus the holdback, so the withheld
    region is restored text rather than a raw placeholder."""
    module = _load(monkeypatch, streaming=True)
    calls = []

    async def fake(path, session_id, payload):
        calls.append((path, payload))
        if path.endswith("/stream"):
            return {"text": "Contact jane", "carry": ".doe@example.com"}
        return {"texts": ["Contact jane.doe@example.com"]}

    monkeypatch.setattr(module, "_call_shield", fake)
    body = _post(TestClient(module.app), _body("response", ["Contact <EMAIL_ADDRESS>"])).json()

    assert [call[0] for call in calls] == ["/v1/guard/rehydrate/stream", "/v1/guard/rehydrate"]
    assert calls[0][1] == {"text": "Contact <EMAIL_ADDRESS>", "carry": "", "final": False}
    assert body["action"] == "GUARDRAIL_INTERVENED"
    assert body["texts"] == ["Contact jane.doe@example.com"]
    assert body["stream_holdback_chars"] == [len(".doe@example.com")]


def test_streaming_holdback_is_a_list_with_one_entry_per_text(monkeypatch):
    """LiteLLM applies `stream_holdback_chars` per choice, from a list aligned with `texts`
    (`GenericGuardrailAPIResponse.stream_holdback_chars: list[int]`). A scalar is dropped
    on the floor: the stream then goes out with no holdback, the raw placeholder's first
    characters are emitted, and once the restored text is shorter than what was already
    emitted the client never receives the rest. Seen against the official image at 1.105.0:
    the reply ended mid-stand-in. One entry per text, even when a text withholds nothing."""
    module = _load(monkeypatch, streaming=True)

    async def fake(path, session_id, payload):
        if path.endswith("/stream"):
            text = payload["text"]
            if "<EMAIL_ADDRESS>" in text:
                return {"text": text.split("<EMAIL_ADDRESS>")[0], "carry": "<EMAIL_ADDRESS>"}
            return {"text": text, "carry": ""}
        return {"texts": [t.replace("<EMAIL_ADDRESS>", "jane.doe@example.com") for t in payload["texts"]]}

    monkeypatch.setattr(module, "_call_shield", fake)
    body = _post(TestClient(module.app), _body("response", ["Contact <EMAIL_ADDRESS>", "No value here"])).json()

    assert body["action"] == "GUARDRAIL_INTERVENED"
    assert body["texts"] == ["Contact jane.doe@example.com", "No value here"]
    assert body["stream_holdback_chars"] == [len("<EMAIL_ADDRESS>"), 0]
    assert isinstance(body["stream_holdback_chars"], list)


def test_streaming_blocks_when_the_withheld_length_is_missing(monkeypatch):
    """No holdback means no way to keep a placeholder off the wire, so refuse."""
    module = _load(monkeypatch, streaming=True)

    async def fake(path, session_id, payload):
        return {"text": "x"} if path.endswith("/stream") else {"texts": ["ok"]}

    monkeypatch.setattr(module, "_call_shield", fake)
    assert _post(TestClient(module.app), _body("response")).json()["action"] == "BLOCKED"


def test_streaming_flag_does_not_change_the_request_side(monkeypatch):
    """Redaction always uses the batch endpoint; only the reply side has a holdback."""
    module = _load(monkeypatch, streaming=True)
    seen = []

    async def fake(path, session_id, payload):
        seen.append(path)
        return {"texts": ["<EMAIL_ADDRESS>"]}

    monkeypatch.setattr(module, "_call_shield", fake)
    body = _post(TestClient(module.app), _body("request", ["a@b.com"])).json()

    assert seen == ["/v1/guard/redact"]
    assert body["texts"] == ["<EMAIL_ADDRESS>"]
    assert body["stream_holdback_chars"] is None
