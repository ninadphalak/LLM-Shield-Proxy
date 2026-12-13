"""No request string goes out unscanned because of the name of its key.

Tool call ids and names, signatures, `data`, a block's `type`, a message's `role`, `model`,
and the text fields of a media payload (an image URL, a file id, a media type) used to reach
the provider as sent. They are now read by the structured detectors only: real ids go out
unchanged, and an email address, SSN, card number or key id written there is replaced. Bytes go
out unchanged only when is_binary() proves them binary. REFERENCE_FIELD_SCAN=off forwards
them as sent, as 1.11.0 did; PAYLOAD_PROTECTED_KEYS and payload_skip_keys still skip a key whole.

Every test sends a request through the proxy to a stub provider.
"""

from __future__ import annotations

import base64
import json
import random
import string
from typing import Any, Callable, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import request_policy_ctx, settings

client = TestClient(app)

# Built at run time: no key-shaped literal in the source.
EMAIL = "jane.doe" + "@" + "example.com"
SSN = "512-34-" + "6789"
CARD = "4111 1111 " + "1111 1111"
AWS = "AK" + "IA" + "Z7QW3RT5YU8PLM2X"
VALUES = {"email": EMAIL, "ssn": SSN, "card": CARD, "aws": AWS}

OPENAI = "https://api.openai.com"
ANTHROPIC = "https://api.anthropic.com"
GEMINI = "https://generativelanguage.googleapis.com"
ROUTES = {
    "chat": (OPENAI, "/v1/chat/completions"),
    "responses": (OPENAI, "/v1/responses"),
    "anthropic": (ANTHROPIC, "/v1/messages"),
    "gemini": (GEMINI, "/v1beta/models/gemini-2.5-flash:generateContent"),
}
HEADERS = {
    "chat": {"Authorization": "Bearer sk-" + "proj-" + "clientkey0123456789abcdefghij"},
    "responses": {"Authorization": "Bearer sk-" + "proj-" + "clientkey0123456789abcdefghij"},
    "anthropic": {"x-api-key": "sk-" + "ant-" + "clientkey0123456789abcdefghij", "anthropic-version": "2023-06-01"},
    "gemini": {"x-goog-api-key": "AI" + "za" + "SyClientKey0123456789abcdefghijklm"},
}
CHAT_REPLY = {"id": "c1", "object": "chat.completion", "created": 1, "model": "m",
              "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]}

rng = random.Random(7)
# A 1x1 PNG, and random bytes the size of a thinking signature.
PNG = base64.b64encode(bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c63f8ffff3f0005fe02fea7d5b2a10000000049454e44ae426082"
)).decode()
SIGNATURE = base64.b64encode(rng.randbytes(600)).decode()
ENCRYPTED = base64.urlsafe_b64encode(rng.randbytes(900)).decode()


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _chat(*messages: Dict[str, Any], **extra: Any) -> Dict[str, Any]:
    return {"model": "gpt-4o", "messages": [{"role": "user", "content": "hello"}, *messages], **extra}


def _tool_call(call_id: str = "call_1", name: str = "lookup", call_type: str = "function") -> Dict[str, Any]:
    return {"role": "assistant", "content": None,
            "tool_calls": [{"id": call_id, "type": call_type, "function": {"name": name, "arguments": "{}"}}]}


def _anthropic(*messages: Dict[str, Any], **extra: Any) -> Dict[str, Any]:
    return {"model": "claude-sonnet-4-20250514", "max_tokens": 10,
            "messages": [{"role": "user", "content": "hi"}, *messages], **extra}


# (route, body builder). One cell per kind of field that used to pass by its key's name.
CELLS: Dict[str, tuple[str, Callable[[str], Dict[str, Any]]]] = {
    # strings directly under an id, name, signature or data key
    "chat tool_call_id": ("chat", lambda v: _chat(_tool_call(), {"role": "tool", "tool_call_id": v, "content": "x"})),
    "responses call_id and name": ("responses", lambda v: {"model": "gpt-4o", "input": [
        {"type": "function_call", "call_id": v, "name": v, "arguments": "{}"},
        {"type": "function_call_output", "call_id": v, "output": "ok"}]}),
    "responses encrypted_content": ("responses", lambda v: {"model": "gpt-4o", "input": [
        {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": v}]}),
    "anthropic tool_use id": ("anthropic", lambda v: _anthropic(
        {"role": "assistant", "content": [{"type": "tool_use", "id": v, "name": "f", "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": v, "content": "ok"}]})),
    "anthropic thinking signature": ("anthropic", lambda v: _anthropic(
        {"role": "assistant", "content": [{"type": "thinking", "thinking": "t", "signature": v}, {"type": "text", "text": "ok"}]},
        {"role": "user", "content": "go"})),
    "anthropic redacted_thinking data": ("anthropic", lambda v: _anthropic(
        {"role": "assistant", "content": [{"type": "redacted_thinking", "data": v}, {"type": "text", "text": "ok"}]},
        {"role": "user", "content": "go"})),
    # an id key deeper down
    "chat audio id": ("chat", lambda v: _chat({"role": "assistant", "content": None, "audio": {"id": v}})),
    # handled keys no shape walk scans
    "chat tool call type": ("chat", lambda v: _chat(_tool_call(call_type=v))),
    "chat function name": ("chat", lambda v: _chat(_tool_call(name=v))),
    "chat block type": ("chat", lambda v: _chat({"role": "user", "content": [{"type": v, "text": "hi"}]})),
    "responses interpreter url": ("responses", lambda v: {"model": "gpt-4o", "input": [
        {"type": "code_interpreter_call", "id": "ci_1", "code": "x", "outputs": [{"type": "image", "url": "https://f.example.net/" + v}]}]}),
    "anthropic document media_type": ("anthropic", lambda v: _anthropic({"role": "user", "content": [
        {"type": "document", "source": {"type": "text", "media_type": v, "data": "x"}}, {"type": "text", "text": "s"}]})),
    # strings under a built-in structural key
    "chat model": ("chat", lambda v: _chat(model="gpt-4o-" + v)),
    "chat metadata type": ("chat", lambda v: _chat(metadata={"type": v})),
    "gemini functionCall args type": ("gemini", lambda v: {"contents": [
        {"role": "user", "parts": [{"text": "hi"}]}, {"role": "model", "parts": [{"functionCall": {"name": "f", "args": {"type": v}}}]}]}),
    # media payloads
    "chat image_url query": ("chat", lambda v: _chat({"role": "user", "content": [
        {"type": "image_url", "image_url": {"url": "https://img.example.net/x.png?owner=" + v}}]})),
    "chat file file_id": ("chat", lambda v: _chat({"role": "user", "content": [{"type": "file", "file": {"file_id": v}}]})),
    "chat input_audio text bytes": ("chat", lambda v: _chat({"role": "user", "content": [
        {"type": "input_audio", "input_audio": {"data": b64("record " + v + " end"), "format": "wav"}}]})),
    "anthropic image text bytes": ("anthropic", lambda v: _anthropic({"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64("record " + v + " end")}}]})),
    "anthropic document file source": ("anthropic", lambda v: _anthropic({"role": "user", "content": [
        {"type": "document", "source": {"type": "file", "file_id": v}}, {"type": "text", "text": "s"}]})),
    "gemini inlineData text bytes": ("gemini", lambda v: {"contents": [{"role": "user", "parts": [
        {"inlineData": {"mimeType": "application/pdf", "data": b64("record " + v + " end")}}, {"text": "s"}]}]}),
}

# A URL keeps a credential, as the request URL does (url_scan); other values are replaced.
URL_CELLS = {"chat image_url query", "responses interpreter url"}


def _forwarded(httpx_mock, monkeypatch, route: str, body: Dict[str, Any], reply: Any = None) -> str:
    """The body the stub provider received, as text."""
    base, path = ROUTES[route]
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", base)
    sent: List[str] = []

    def stub(request: httpx.Request) -> httpx.Response:
        sent.append(request.content.decode("utf-8"))
        return httpx.Response(200, json=reply(request) if callable(reply) else CHAT_REPLY)

    httpx_mock.add_callback(stub, is_reusable=True)
    response = client.post(path, headers=HEADERS[route], json=body)
    assert response.status_code == 200, response.text
    return sent[0]


def _carried(forwarded: str, value: str) -> bool:
    return any(form in forwarded for form in (value, value.replace(" ", ""), b64("record " + value + " end")))


@pytest.mark.parametrize("value", list(VALUES))
@pytest.mark.parametrize("cell", list(CELLS))
def test_a_value_in_a_reference_field_is_replaced(httpx_mock, monkeypatch, cell, value):
    route, build = CELLS[cell]
    if cell in URL_CELLS and value == "aws":
        pytest.skip("a key id in a URL is forwarded as sent, as on the request URL")
    forwarded = _forwarded(httpx_mock, monkeypatch, route, build(VALUES[value]))
    assert not _carried(forwarded, VALUES[value]), forwarded


@pytest.mark.parametrize("cell", list(CELLS))
def test_off_forwards_reference_fields_as_1_11_0_did(httpx_mock, monkeypatch, cell):
    monkeypatch.setattr(settings, "REFERENCE_FIELD_SCAN", "off")
    route, build = CELLS[cell]
    forwarded = _forwarded(httpx_mock, monkeypatch, route, build(EMAIL))
    assert _carried(forwarded, EMAIL), forwarded


def test_off_is_a_per_key_setting(httpx_mock, monkeypatch):
    """Like the other scan settings, a virtual key's policy can set it."""
    token = request_policy_ctx.set({"REFERENCE_FIELD_SCAN": "off"})
    try:
        assert settings.REFERENCE_FIELD_SCAN == "off"
    finally:
        request_policy_ctx.reset(token)
    assert settings.REFERENCE_FIELD_SCAN == "structured"


def _ids(prefix: str, alphabet: str, size: int) -> str:
    return prefix + "".join(rng.choice(alphabet) for _ in range(size))


def test_real_ids_signatures_and_media_go_out_byte_for_byte(httpx_mock, monkeypatch):
    """Normal agent traffic is unchanged: ids, type tags, model names, signatures, media."""
    alnum = string.ascii_letters + string.digits
    call_id = _ids("call_", alnum, 24)
    signed = (
        "https://bucket.s3.amazonaws.com/img/a.png?X-Amz-Algorithm=AWS4-HMAC-SHA256"
        "&X-Amz-Credential=" + "AK" + "IA" + "ABCDEFGHIJKLMNOP" + "%2F20250101%2Fus-east-1%2Fs3%2Faws4_request"
        "&X-Amz-Date=20250101T120000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Signature=" + "ab12" * 16
    )
    # A signed link names its signer: a service account email, a key id. They go out as sent.
    gcs = (
        "https://storage.googleapis.com/bucket/a.png?GoogleAccessId=reader@proj-123456.iam.gserviceaccount.com"
        "&Expires=1767225600&Signature=" + "cd34" * 32
    )
    s3_v2 = (
        "https://bucket.s3.amazonaws.com/img/b.png?AWSAccessKeyId=" + "AK" + "IA" + "Z7QW3RT5YU8PLM2X"
        + "&Expires=1767225600&Signature=" + "ef56" * 7
    )
    chat = {
        "model": "gpt-4o-mini-2024-07-18",
        "messages": [
            {"role": "user", "content": [
                {"type": "text", "text": "what is in these?"},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64," + PNG, "detail": "low"}},
                {"type": "image_url", "image_url": {"url": signed}},
                {"type": "image_url", "image_url": {"url": gcs}},
                {"type": "image_url", "image_url": {"url": s3_v2}},
                {"type": "input_audio", "input_audio": {"data": PNG, "format": "wav"}},
                {"type": "file", "file": {"file_id": _ids("file-", alnum, 22)}},
            ]},
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": call_id, "type": "function", "function": {"name": "mcp__github__search_issues", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": call_id, "content": "none"},
        ],
    }
    assert json.loads(_forwarded(httpx_mock, monkeypatch, "chat", chat)) == chat

    tool_id = _ids("toolu_01", alnum, 22)
    anthropic = {
        "model": "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0",
        "max_tokens": 10,
        "messages": [
            {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": PNG}},
                                         {"type": "text", "text": "hi"}]},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "plan", "signature": SIGNATURE},
                {"type": "redacted_thinking", "data": ENCRYPTED},
                {"type": "tool_use", "id": tool_id, "name": "get_weather", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": tool_id, "content": "sunny"}]},
        ],
    }
    assert json.loads(_forwarded(httpx_mock, monkeypatch, "anthropic", anthropic)) == anthropic


def test_a_gemini_thought_signature_in_a_model_turn_goes_out_unchanged(httpx_mock, monkeypatch):
    """Gemini's own API writes `thoughtSignature` in a part. It was read as text, and the
    entropy tier changed real signatures, so the replayed function call lost its signature."""
    signature = base64.b64encode(random.Random(3).randbytes(600)).decode()
    body = {"contents": [
        {"role": "user", "parts": [{"text": "weather in Paris?"}]},
        {"role": "model", "parts": [{"functionCall": {"name": "get_weather", "args": {"city": "Paris"}},
                                     "thoughtSignature": signature}]},
        {"role": "user", "parts": [{"functionResponse": {"name": "get_weather", "response": {"t": 20}}}]},
    ]}
    assert json.loads(_forwarded(httpx_mock, monkeypatch, "gemini", body)) == body
    body["contents"][1]["parts"][0]["thoughtSignature"] = AWS
    assert AWS not in _forwarded(httpx_mock, monkeypatch, "gemini", body)


# Numeric ids that pass a payment IIN and the Luhn check, as about 3% of random ones do.
ENDPOINT_ID = "51051051" + "05105100"
PATH_ID = "46697726" + "09687288"


@pytest.mark.parametrize("model", [
    "projects/123456789012/locations/us-central1/endpoints/" + ENDPOINT_ID,
    "vertex_ai/" + ENDPOINT_ID,
])
def test_a_numeric_id_in_a_model_path_or_url_is_not_a_card(httpx_mock, monkeypatch, model):
    """A Vertex endpoint id in `model`, a numeric path segment in a signed URL: inside a longer
    value a bare digit run is an id. Changed, the model no longer resolves and the signature
    no longer matches."""
    presigned = (
        "https://bkt.s3.us-east-1.amazonaws.com/uploads/" + PATH_ID + "/a.png?X-Amz-Algorithm=AWS4-HMAC-SHA256"
        "&X-Amz-Signature=" + "ab12" * 16
    )
    gcs = "https://storage.googleapis.com/bkt/" + PATH_ID + "/b.png"
    body = {"model": model, "messages": [{"role": "user", "content": [
        {"type": "text", "text": "what is this"},
        {"type": "image_url", "image_url": {"url": presigned}},
        {"type": "image_url", "image_url": {"url": gcs}}]}]}
    assert json.loads(_forwarded(httpx_mock, monkeypatch, "chat", body)) == body


def test_a_card_written_whole_or_in_groups_is_still_replaced(httpx_mock, monkeypatch):
    bare = CARD.replace(" ", "")
    body = _chat(*[m for call_id in (bare, "ref-" + CARD.replace(" ", "-")) for m in (
        _tool_call(call_id=call_id), {"role": "tool", "tool_call_id": call_id, "content": "x"})])
    forwarded = _forwarded(httpx_mock, monkeypatch, "chat", body)
    assert bare not in forwarded and CARD.replace(" ", "-") not in forwarded


PROVIDER_KEYS = {
    "openai project": "sk-" + "proj-" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7cDe0fGh3iJk6lMn9oPq2rSt5uVw8xYz1A",
    "anthropic": "sk-" + "ant-api03-" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7cDe0fGh3iJk6lMn9oPq2rSt5uVw8xYz1AbCd-MnOpQrAA",
}


@pytest.mark.parametrize("name", list(PROVIDER_KEYS))
def test_a_provider_key_in_an_id_or_signature_is_replaced(httpx_mock, monkeypatch, name):
    """OpenAI and Anthropic keys are Tier 1 formats added after 1.8.0; ids and signatures read them too."""
    key = PROVIDER_KEYS[name]
    chat = _chat(_tool_call(call_id="call-" + key), {"role": "tool", "tool_call_id": "call-" + key, "content": "x"})
    assert key not in _forwarded(httpx_mock, monkeypatch, "chat", chat)
    anthropic = _anthropic(
        {"role": "assistant", "content": [{"type": "thinking", "thinking": "t", "signature": key},
                                          {"type": "tool_use", "id": "toolu-" + key, "name": "f", "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu-" + key, "content": "ok"}]},
    )
    assert key not in _forwarded(httpx_mock, monkeypatch, "anthropic", anthropic)


@pytest.mark.parametrize("setting, value", [
    ("REDACTION_DISABLED_TYPES", "EMAIL"),
    ("REDACTION_ALLOW_VALUES", "support@company.com"),
])
def test_the_operator_choices_apply_to_reference_fields(httpx_mock, monkeypatch, setting, value):
    """A type turned off, or an allowed value, goes out as sent in an image URL and an id too."""
    monkeypatch.setattr(settings, setting, value)
    kept = "support" + "@" + "company.com"
    url = "https://cdn.company.com/" + kept + "/logo.png"
    body = _chat(_tool_call(call_id=kept), {"role": "tool", "tool_call_id": kept, "content": "x"},
                 {"role": "user", "content": [{"type": "image_url", "image_url": {"url": url}}]})
    assert json.loads(_forwarded(httpx_mock, monkeypatch, "chat", body)) == body


def test_a_token_in_a_signature_is_not_taken_for_binary(httpx_mock, monkeypatch):
    """40 characters of URL-safe base64 decode to bytes that look binary, but that is the size
    of a key, not of a signature: under 128 characters only a file signature proves binary."""
    token = "gh" + "p_" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))
    body = _anthropic(
        {"role": "assistant", "content": [{"type": "thinking", "thinking": "t", "signature": token}, {"type": "text", "text": "ok"}]},
        {"role": "user", "content": "go"},
    )
    assert token not in _forwarded(httpx_mock, monkeypatch, "anthropic", body)


def test_operator_listed_keys_are_still_skipped_whole(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "PAYLOAD_PROTECTED_KEYS", "tool_call_id")
    body = _chat(_tool_call(), {"role": "tool", "tool_call_id": EMAIL, "content": "x"})
    assert EMAIL in _forwarded(httpx_mock, monkeypatch, "chat", body)


def test_payload_skip_keys_are_still_skipped_whole(httpx_mock, monkeypatch):
    token = request_policy_ctx.set({"payload_skip_keys": ["model"]})
    try:
        from llm_shield_proxy.engines.pii_engine import PIIEngine
        from llm_shield_proxy.engines.vault import Vault

        payload = {"model": "gpt-" + EMAIL, "messages": [{"role": "user", "content": "hi"}]}
        assert PIIEngine(enable_tier3=False).redact_payload(payload, Vault())["model"] == payload["model"]
    finally:
        request_policy_ctx.reset(token)


def test_text_bytes_are_scanned_not_refused_under_block(httpx_mock, monkeypatch):
    """A media field that holds text is scanned like text, not treated as an unmapped blob."""
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    body = _chat({"role": "user", "content": [
        {"type": "image_url", "image_url": {"url": "data:text/plain;base64," + b64("record " + EMAIL + " end")}}]})
    forwarded = _forwarded(httpx_mock, monkeypatch, "chat", body)
    assert not _carried(forwarded, EMAIL)
    url = json.loads(forwarded)["messages"][1]["content"][0]["image_url"]["url"]
    assert url.startswith("data:text/plain;base64,")


@pytest.mark.parametrize("urlsafe", [False, True])
def test_base64_text_in_a_data_field_stays_valid_base64(httpx_mock, monkeypatch, urlsafe):
    """Base64 of text in a bytes field (a text/plain inline file): the value inside is
    replaced and the field is still base64, in the alphabet it was written in."""
    raw = ("Notes for the March invoice. Contact " + EMAIL + " with questions. ~~~???").encode()
    if urlsafe:
        data = base64.urlsafe_b64encode(raw).decode()
        body = _anthropic(
            {"role": "assistant", "content": [{"type": "redacted_thinking", "data": data}, {"type": "text", "text": "ok"}]},
            {"role": "user", "content": "go"},
        )
        forwarded = json.loads(_forwarded(httpx_mock, monkeypatch, "anthropic", body))
        sent = forwarded["messages"][1]["content"][0]["data"]
    else:
        data = base64.b64encode(raw).decode()
        body = {"contents": [{"role": "user", "parts": [
            {"inlineData": {"mimeType": "text/plain", "data": data}}, {"text": "summarise"}]}]}
        forwarded = json.loads(_forwarded(httpx_mock, monkeypatch, "gemini", body))
        sent = forwarded["contents"][0]["parts"][0]["inlineData"]["data"]
    text = base64.b64decode(sent, altchars=b"-_" if urlsafe else None, validate=True).decode("utf-8")
    assert EMAIL not in text
    assert text.startswith("Notes for the March invoice. Contact ") and text.endswith(" with questions. ~~~???")


def test_a_replaced_id_the_model_echoes_comes_back(httpx_mock, monkeypatch):
    """The stand-in the provider saw in a tool call id is restored in the reply."""
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)

    def echo(request: httpx.Request) -> Dict[str, Any]:
        seen = json.loads(request.content)["messages"][2]["tool_call_id"]
        reply = json.loads(json.dumps(CHAT_REPLY))
        reply["choices"][0]["message"]["content"] = "the call was " + seen
        return reply

    base, path = ROUTES["chat"]
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", base)
    sent: List[str] = []

    def stub(request: httpx.Request) -> httpx.Response:
        sent.append(request.content.decode("utf-8"))
        return httpx.Response(200, json=echo(request))

    httpx_mock.add_callback(stub)
    body = _chat(_tool_call(call_id=EMAIL), {"role": "tool", "tool_call_id": EMAIL, "content": "x"})
    response = client.post(path, headers=HEADERS["chat"], json=body)
    assert response.status_code == 200, response.text
    assert EMAIL not in sent[0]
    assert response.json()["choices"][0]["message"]["content"] == "the call was " + EMAIL


def test_a_value_in_a_one_way_reference_field_stays_one_way(httpx_mock, monkeypatch):
    """The same id in `instructions` (one-way, walked first) and as a call id in `input`: the
    model's echo of the first stand-in is not restored, the echo of the second is."""
    value = "ref-" + EMAIL

    def echo(request: httpx.Request) -> Dict[str, Any]:
        sent = json.loads(request.content)
        one_way, restorable = sent["instructions"][0]["id"], sent["input"][0]["call_id"]
        assert one_way != restorable
        return {"id": "r", "object": "response", "status": "completed", "model": "m", "output": [
            {"type": "message", "id": "m1", "role": "assistant", "status": "completed",
             "content": [{"type": "output_text", "text": one_way + " | " + restorable, "annotations": []}]}]}

    body = {"model": "gpt-4o",
            "instructions": [{"type": "message", "id": value, "role": "developer", "content": "be brief"}],
            "input": [{"type": "function_call", "call_id": value, "name": "f", "arguments": "{}"},
                      {"type": "function_call_output", "call_id": value, "output": "ok"}]}
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    httpx_mock.add_callback(lambda request: httpx.Response(200, json=echo(request)))
    response = client.post("/v1/responses", headers=HEADERS["responses"], json=body)
    assert response.status_code == 200, response.text
    one_way, restored = response.json()["output"][0]["content"][0]["text"].split(" | ")
    assert EMAIL not in one_way and restored == value


@pytest.mark.parametrize("separator", ["/", "-", "+"])
def test_a_value_inside_a_long_run_is_found(httpx_mock, monkeypatch, separator):
    """The structured patterns read the whole text: a value in the middle of a path or token
    list over 8,192 characters was not found, because only the run's edges were read."""
    pad = separator.join(f"seg{index}" for index in range(1500))
    text = pad + separator + SSN + separator + AWS + separator + pad
    forwarded = _forwarded(httpx_mock, monkeypatch, "chat", _chat({"role": "user", "content": text}))
    assert SSN not in forwarded and AWS not in forwarded
    assert forwarded.count("seg1499") == 2


def test_a_uuid_id_is_not_read_as_a_card_number(httpx_mock, monkeypatch):
    """The first three groups of these UUIDs pass the IIN and Luhn checks."""
    ids = ["36321910-7105-4412-b8c5-85913147130e", "run_34985137-3352-4305-9ef6-9f0f859fe5ba"]
    body = _chat(*[m for call_id in ids for m in (_tool_call(call_id=call_id), {"role": "tool", "tool_call_id": call_id, "content": "x"})])
    assert json.loads(_forwarded(httpx_mock, monkeypatch, "chat", body)) == body


def test_the_memory_of_clean_values_is_bounded(monkeypatch):
    """Values found clean are remembered as hashes, at most _CLEAN_REFERENCE_LIMIT per pattern
    list and _CLEAN_REFERENCE_LISTS lists; a remembered value is still charged to the budget."""
    from llm_shield_proxy.engines import pii_engine as engine_module
    from llm_shield_proxy.engines.pii_engine import CompiledProfile, PIIEngine, ScanBudgetExceeded, request_scan_budget

    monkeypatch.setattr(engine_module, "_CLEAN_REFERENCE_LIMIT", 50)
    monkeypatch.setattr(engine_module, "_CLEAN_REFERENCES", {})
    engine = PIIEngine(enable_tier3=False)
    for index in range(120):
        assert engine._reference_spans(f"call_{index:06d}x", None) == []
    sizes = [len(entry[1]) for entry in engine_module._CLEAN_REFERENCES.values()]
    assert sizes and max(sizes) <= 50
    for index in range(engine_module._CLEAN_REFERENCE_LISTS + 3):
        profile = CompiledProfile(name=f"p{index}", tier1_patterns=list(engine._global_strict_profile.tier1_patterns))
        engine._reference_spans("call_1", profile)
    assert len(engine_module._CLEAN_REFERENCES) <= engine_module._CLEAN_REFERENCE_LISTS
    engine._reference_spans("call_remembered", None)
    with request_scan_budget(separate=True, limit=10), pytest.raises(ScanBudgetExceeded):
        engine._reference_spans("call_remembered", None)
