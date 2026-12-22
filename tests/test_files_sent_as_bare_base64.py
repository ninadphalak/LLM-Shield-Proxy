"""A file a request carries as base64 with no `data:` prefix is read as a file, in every shape.

Text is decoded and scanned in any script and stays valid base64. A binary file arrives byte for
byte. The shapes are the fields of the routed providers that hold a file this way.
"""

from __future__ import annotations

import base64
import io
import json
import random
import zipfile
from typing import Any, Callable, Dict, Tuple
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger

OPENAI = "https://api.openai.com"
EMAIL = "marta.kowalczyk@example.org"
SSN = "123-45-6789"
client = TestClient(app)


def _user(block: Dict[str, Any]) -> Dict[str, Any]:
    return {"model": "m", "messages": [{"role": "user", "content": [block]}]}


def _input_file(data: str, name: str) -> Dict[str, Any]:
    return {"type": "input_file", "filename": name, "file_data": data}


def _parts(part: Dict[str, Any]) -> Dict[str, Any]:
    return {"contents": [{"role": "user", "parts": [part]}]}


def _mime(name: str) -> str:
    return "text/plain" if name.endswith(".txt") else "application/octet-stream"


def _converse(data: str, name: str) -> Dict[str, Any]:
    return {"document": {"name": "a", "format": "txt" if name.endswith(".txt") else "pdf", "source": {"bytes": data}}}


def _anthropic(data: str, name: str) -> Dict[str, Any]:
    return {"type": "document", "source": {"type": "base64", "media_type": _mime(name), "data": data}}


# name: a request that carries the base64 in a file of the given name.
SHAPES: Dict[str, Callable[[str, str], Dict[str, Any]]] = {
    "responses input_file": lambda d, n: {"input": [{"role": "user", "content": [_input_file(d, n)]}]},
    "responses input_file item": lambda d, n: {"input": [_input_file(d, n)]},
    "responses tool output": lambda d, n: {
        "input": [{"type": "function_call_output", "call_id": "c", "output": [_input_file(d, n)]}]},
    "responses prompt variable": lambda d, n: {"prompt": {"id": "pmpt_1", "variables": {"doc": _input_file(d, n)}}},
    "input_file in a chat message": lambda d, n: _user(_input_file(d, n)),
    "chat file": lambda d, n: _user({"type": "file", "file": {"filename": n, "file_data": d}}),
    "chat file with another field": lambda d, n: _user(
        {"type": "file", "file": {"filename": n, "file_data": d, "format": _mime(n)}}),
    "anthropic document": lambda d, n: _user(_anthropic(d, n)),
    "anthropic tool result": lambda d, n: _user(
        {"type": "tool_result", "tool_use_id": "t", "content": [_anthropic(d, n)]}),
    "gemini inlineData": lambda d, n: _parts({"inlineData": {"mimeType": _mime(n), "data": d}}),
    "gemini inline_data": lambda d, n: _parts({"inline_data": {"mime_type": _mime(n), "data": d}}),
    "gemini inlineData with displayName": lambda d, n: _parts(
        {"inlineData": {"mimeType": _mime(n), "data": d, "displayName": "notes"}}),
    "gemini function response": lambda d, n: _parts(
        {"functionResponse": {"name": "f", "parts": [{"inlineData": {"mimeType": _mime(n), "data": d}}]}}),
    "converse document": lambda d, n: _user(_converse(d, n)),
    "converse tool result": lambda d, n: _user({"toolResult": {"toolUseId": "t", "content": [_converse(d, n)]}}),
    "ollama chat images": lambda d, n: {"messages": [{"role": "user", "content": "hi", "images": [d]}]},
    "ollama generate images": lambda d, n: {"model": "l", "prompt": "hi", "images": [d]},
    "responses generated image": lambda d, n: {"input": [{"type": "image_generation_call", "id": "ig_1", "result": d}]},
}

TEXTS = {
    "russian": "Пожалуйста, проверьте план доставки на северный склад. ",
    "japanese": "北の倉庫への配送計画を確認してください。よろしくお願いします。",
    "arabic": "يرجى مراجعة خطة الشحن إلى المستودع الشمالي. ",
    "hindi": "कृपया उत्तरी गोदाम के लिए शिपिंग योजना की समीक्षा करें। ",
    "english": "Please review the shipping plan for the northern depot. ",
}
CODECS = {
    "utf-8": lambda text: text.encode("utf-8"),
    "utf-16-le": lambda text: b"\xff\xfe" + text.encode("utf-16-le"),
    "utf-16-be": lambda text: b"\xfe\xff" + text.encode("utf-16-be"),
}
HEADS = {
    "png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    "pdf": b"%PDF-1.4\n1 0 obj\n<</Type /Catalog>>\nendobj\n",
    "zip": b"PK\x03\x04\x14\x00\x00\x00\x08\x00",
    "random": b"\x9c\x01\xfe",
}
SIZES = {"200 bytes": 200, "3 KB": 3_000, "1 MB": 1_000_000}


def _binary(kind: str, size: int) -> bytes:
    head = HEADS[kind]
    return head + random.Random(f"{kind}{size}").randbytes(size - len(head))


@pytest.fixture(autouse=True)
def vk(monkeypatch):
    key = "vk-bare-base64"
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    for name, value in (
        ("VALID_VIRTUAL_KEYS", key), ("UPSTREAM_BASE_URL", OPENAI), ("UPSTREAM_API_KEY", "sk-proxy-global-key"),
        ("OPENAI_API_KEY", None), ("SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG"),
        ("SHIELD_FAILURE_MODE", "FAIL_CLOSED"), ("ENABLE_DEEP_PAYLOAD_REDACTION", True),
        ("PAYLOAD_PROTECTED_KEYS", ""), ("REFERENCE_FIELD_SCAN", "structured"), ("UNMAPPED_BLOB_POLICY", "warn"),
        ("DOCUMENT_SCAN", "off"), ("ENABLE_FINOPS_METERING", False), ("ENABLE_RETRY_FAILOVER", False),
        ("ENABLE_BLAST_RADIUS_LIMITS", False), ("ENABLE_CANARY_TRIPWIRE", False), ("ENABLE_WATERMARKING", False),
        ("ENABLE_AGENT_BREAKER", False),
    ):
        monkeypatch.setattr(settings, name, value)
    return {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}


def _post(httpx_mock, vk, body: Any) -> Tuple[int, str]:
    """(status, the body the stub provider received)."""
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []}, is_optional=True)
    response = client.post("/v1/chat/completions", headers=vk, content=json.dumps(body))
    requests = httpx_mock.get_requests()
    return response.status_code, requests[-1].content.decode() if requests else response.text


def _longest(body: Any) -> str:
    """The longest string of a body: the file, in every shape above."""
    if isinstance(body, str):
        return body
    items = body.values() if isinstance(body, dict) else body if isinstance(body, list) else ()
    return max((_longest(item) for item in items), key=len, default="")


def _received(httpx_mock, vk, shape: str, data: bytes, name: str) -> bytes:
    status, sent = _post(httpx_mock, vk, SHAPES[shape](base64.b64encode(data).decode(), name))
    assert status == 200, sent
    return base64.b64decode(_longest(json.loads(sent)), validate=True)


@pytest.mark.parametrize("name", ["notes.txt", "notes"])
@pytest.mark.parametrize("codec", CODECS)
@pytest.mark.parametrize("script", TEXTS)
@pytest.mark.parametrize("shape", SHAPES)
def test_values_in_a_text_file_are_replaced(httpx_mock, vk, shape, script, codec, name):
    for repeats in (2, 400):  # below and past the blob ceiling
        text = f"{TEXTS[script] * repeats}{EMAIL} {SSN}\n{TEXTS[script] * repeats}"
        received = _received(httpx_mock, vk, shape, CODECS[codec](text), name).decode(
            "utf-8" if codec == "utf-8" else "utf-16")
        assert EMAIL not in received and SSN not in received, repeats
        assert "[EMAIL_1]" in received and received.startswith(TEXTS[script])


@pytest.mark.parametrize("codec", CODECS)
@pytest.mark.parametrize("script", TEXTS)
@pytest.mark.parametrize("shape", SHAPES)
def test_a_text_file_with_nothing_to_replace_arrives_as_sent(httpx_mock, vk, shape, script, codec):
    for repeats in (2, 400):
        data = CODECS[codec](TEXTS[script] * repeats)
        assert _received(httpx_mock, vk, shape, data, "notes") == data


@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("kind", HEADS)
@pytest.mark.parametrize("shape", SHAPES)
def test_a_binary_file_arrives_byte_for_byte(httpx_mock, vk, shape, kind, size):
    data = _binary(kind, SIZES[size])
    assert _received(httpx_mock, vk, shape, data, "a.bin") == data


def _word_file(text: str) -> bytes:
    out = io.BytesIO()
    space = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr(
            "word/document.xml",
            f'<w:document xmlns:w="{space}"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>',
        )
    return out.getvalue()


@pytest.mark.parametrize("mode", ["redact", "block"])
def test_document_scan_reads_an_input_file_like_the_other_shapes(httpx_mock, vk, monkeypatch, mode):
    pytest.importorskip("pypdf")
    monkeypatch.setattr(settings, "DOCUMENT_SCAN", mode)
    clean, personal = _word_file("Plan for the northern depot"), _word_file(f"Write to {EMAIL} today")
    for shape in ("responses input_file", "chat file", "anthropic document", "gemini inlineData", "converse document"):
        assert _received(httpx_mock, vk, shape, clean, "a.docx") == clean
        before = len(httpx_mock.get_requests())
        status, sent = _post(httpx_mock, vk, SHAPES[shape](base64.b64encode(personal).decode(), "a.docx"))
        if mode == "block":
            assert status == 400 and len(httpx_mock.get_requests()) == before
        else:
            assert status == 200 and "[EMAIL_1]" in sent and EMAIL not in sent


@pytest.mark.parametrize("shape", [name for name in SHAPES if "input_file" in name])
def test_a_large_binary_input_file_is_still_refused_under_the_block_policy(httpx_mock, vk, monkeypatch, shape):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    small, large = _binary("png", 3_000), _binary("png", 50_000)
    assert _received(httpx_mock, vk, shape, small, "a.png") == small
    # A long file whose bytes are mostly printable was forwarded, and still is.
    printable = HEADS["pdf"] + b"0 0 612 792 re W n BT /F1 12 Tf ET\n" * 600
    assert _received(httpx_mock, vk, shape, printable, "a.pdf") == printable
    before = len(httpx_mock.get_requests())
    status, _sent = _post(httpx_mock, vk, SHAPES[shape](base64.b64encode(large).decode(), "a.png"))
    assert status == 413 and len(httpx_mock.get_requests()) == before


@pytest.mark.parametrize("offset", [0, 1_000])
@pytest.mark.parametrize("size", [3_000, 50_000])
def test_an_input_file_with_a_value_in_its_readable_edges_is_replaced(httpx_mock, vk, size, offset):
    """As in a `data:` URI in the same field: the whole file gives way to the marker."""
    data = HEADS["pdf"] + b"%" * offset + f"<</Author ({EMAIL})>>\n".encode() + _binary("random", size)
    encoded = base64.b64encode(data).decode()
    for value in (encoded, f"data:application/pdf;base64,{encoded}"):
        for name in ("a.pdf", "notes.txt"):  # a wrong name does not skip the check
            status, sent = _post(httpx_mock, vk, SHAPES["responses input_file"](value, name))
            assert status == 200 and "[UNMAPPED_BLOB_PII_REDACTED]" in sent and encoded not in sent


@pytest.mark.parametrize("wrapped", [False, True])
@pytest.mark.parametrize("kind", ["pdf", "random"])
@pytest.mark.parametrize(
    "shape", [name for name in SHAPES if name.startswith(("responses", "input_file", "ollama", "converse"))]
    + ["chat file with another field", "gemini inlineData with displayName"]
)
def test_the_block_policy_refuses_a_small_file_with_a_value_in_its_edges(httpx_mock, vk, monkeypatch, shape, kind, wrapped):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    data = HEADS[kind] + f"<</Author ({EMAIL})>>\n".encode() + _binary("random", 3_000)
    encoded = (base64.encodebytes if wrapped else base64.b64encode)(data).decode()
    with patch.object(AuditLogger, "log_unmapped_blob") as audit:
        status, answer = _post(httpx_mock, vk, SHAPES[shape](encoded, "a.pdf"))
    assert status == 413 and json.loads(answer)["error"]["type"] == "unmapped_blob"
    assert EMAIL not in answer and httpx_mock.get_requests() == []
    assert audit.call_count == 1 and audit.call_args.kwargs["size_bytes"] == len(encoded)


def test_text_that_is_not_base64_is_scanned_as_it_stands(httpx_mock, vk):
    _status, sent = _post(httpx_mock, vk, SHAPES["responses input_file"](f"Write to {EMAIL}, please", "notes.txt"))
    assert "Write to [EMAIL_1], please" in sent


@pytest.mark.parametrize("shape", [name for name in SHAPES if "image" not in name])
def test_a_file_that_says_it_is_text_is_scanned_in_an_unknown_character_set(httpx_mock, vk, shape):
    text = "Größe und Maße der Tür: überprüfen. äöüÄÖÜß " * 20 + EMAIL
    received = _received(httpx_mock, vk, shape, text.encode("cp1252"), "notes.txt").decode("cp1252")
    assert EMAIL not in received and received.startswith("Größe und Maße")


def _in_data(place: str, data: Any) -> Dict[str, Any]:
    """`data` as a tool input, a tool result or metadata, in each request format."""
    message: Dict[str, Any] = {"role": "user", "content": "hi"}
    if place.startswith("metadata"):
        base = {"chat": {"messages": [message]}, "responses": {"input": "hi"}, "gemini": {"contents": []},
                "ollama": {"model": "l", "prompt": "hi"}}[place.split(" ")[1]]
        return {**base, "metadata": data}
    return {
        "chat input": lambda: {"messages": [{"role": "assistant", "tool_calls": [
            {"id": "c", "type": "function", "function": {"name": "f", "arguments": data}}]}]},
        "anthropic input": lambda: _user({"type": "tool_use", "id": "t", "name": "f", "input": data}),
        "anthropic result": lambda: _user(
            {"type": "tool_result", "tool_use_id": "t", "content": [{"type": "json", "json": data}]}),
        "converse input": lambda: _user({"toolUse": {"toolUseId": "t", "name": "f", "input": data}}),
        "converse result": lambda: _user({"toolResult": {"toolUseId": "t", "content": [{"json": data}]}}),
        "gemini input": lambda: _parts({"functionCall": {"name": "f", "args": data}}),
        "gemini result": lambda: _parts({"functionResponse": {"name": "f", "response": data}}),
        "cohere input": lambda: {"message": "x", "tool_results": [{"call": {"name": "f", "parameters": data}}]},
        "cohere result": lambda: {"message": "x", "tool_results": [{"call": {"name": "f"}, "outputs": [data]}]},
        "responses input": lambda: {"input": [{"type": "function_call", "call_id": "c", "arguments": data}]},
        "responses result": lambda: {"input": [{"type": "function_call_output", "call_id": "c", "output": data}]},
        "ollama input": lambda: {"model": "l", "messages": [
            {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "f", "arguments": data}}]}]},
    }[place]()


DATA_PLACES = [
    "metadata chat", "metadata responses", "metadata gemini", "metadata ollama", "chat input", "anthropic input",
    "anthropic result", "converse input", "converse result", "gemini input", "gemini result", "cohere input",
    "cohere result", "responses input", "responses result", "ollama input",
]


@pytest.mark.parametrize("place", DATA_PLACES)
def test_the_name_of_a_file_field_in_other_data_does_not_make_a_file(httpx_mock, vk, place):
    secret = base64.b64encode(_binary("random", 200)).decode()
    # A number below a field named `parameters`, as in a Cohere call, is not checked (LIMITATIONS.md).
    numbers = [] if place == "cohere input" else [4111111111111111]
    for value in (secret, EMAIL, "4111 1111 1111 1111", *numbers):
        for data in (
            {"images": [value]}, {"images": value}, {"file_data": value}, {"result": value},
            {"file": {"file_data": value, "note": "x"}},
            {"inlineData": {"mimeType": "image/png", "data": value, "displayName": "x"}},
            {"note": {"type": "input_file", "file_data": value}}, {"type": "input_file", "file_data": value},
        ):
            _status, sent = _post(httpx_mock, vk, _in_data(place, data))
            assert str(value) not in sent, data


def test_the_block_policy_reads_a_small_known_file_past_its_first_bytes(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    data = HEADS["pdf"] + b"%" * 1_000 + f"<</Author ({EMAIL})>>\n".encode() + _binary("random", 3_000)
    for encode in (base64.b64encode, base64.encodebytes):
        for shape in ("responses input_file", "converse document"):
            for name in ("a.pdf", "notes.txt"):  # a wrong name does not skip the check
                status, _answer = _post(httpx_mock, vk, SHAPES[shape](encode(data).decode(), name))
                assert status == 413, (shape, name)


@pytest.mark.parametrize("policy", ["warn", "block"])
def test_the_numbers_inside_a_pdf_are_not_a_value(httpx_mock, vk, monkeypatch, policy):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    data = HEADS["pdf"] + b"/FontBBox [4155550134 0 612 792]\nstartxref 4155550199\n" + _binary("random", 3_000)
    for shape in ("responses input_file", "converse document"):
        assert _received(httpx_mock, vk, shape, data, "a.pdf") == data


def test_a_converse_file_that_says_it_is_text_is_scanned_under_the_block_policy(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    text = (f"Адрес {EMAIL} склад. " + TEXTS["russian"] * 10).encode("cp1251")
    received = _received(httpx_mock, vk, "converse document", text, "notes.txt")
    assert b"[EMAIL_1]" in received and EMAIL.encode() not in received


def test_a_part_of_another_kind_holds_no_file(httpx_mock, vk):
    secret = base64.b64encode(_binary("random", 200)).decode()
    for body in (
        {"messages": [{"role": "user", "content": "hi", "file_data": secret}]},
        _user({"type": "text", "text": "hi", "file_data": secret}),
        _user({"type": "text", "text": "hi", "images": [secret]}),
        _user({"type": "text", "text": "hi", "file": {"file_data": secret, "note": "x"}}),
        {"input": [{"type": "mcp_call", "id": "m", "result": secret}]},
        {"input": "hi", "images": [secret]},
        {"model": "l", "messages": [{"role": "user", "content": "hi"}], "images": [secret]},
        _user({"type": "image_generation_call", "result": secret}),
    ):
        assert secret not in _post(httpx_mock, vk, body)[1], body


@pytest.mark.parametrize("shape", [name for name in SHAPES if "image" not in name])
@pytest.mark.parametrize("codec", CODECS)
def test_base64_with_line_breaks_is_read_too(httpx_mock, vk, shape, codec):
    text = CODECS[codec](TEXTS["russian"] * 30 + EMAIL)
    clean = _binary("png", 3_000)
    _status, sent = _post(httpx_mock, vk, SHAPES[shape](base64.encodebytes(text).decode(), "notes.txt"))
    received = base64.b64decode(_longest(json.loads(sent))).decode("utf-8" if codec == "utf-8" else "utf-16")
    assert EMAIL not in received and "[EMAIL_1]" in received
    body = SHAPES[shape](base64.encodebytes(clean).decode(), "a.png")
    assert json.loads(_post(httpx_mock, vk, body)[1]) == body


def test_a_wrapped_file_with_a_value_in_its_edges_is_replaced(httpx_mock, vk):
    data = HEADS["pdf"] + b"%" * 1_000 + f"<</Author ({EMAIL})>>\n".encode() + _binary("random", 3_000)
    _status, sent = _post(httpx_mock, vk, SHAPES["responses input_file"](base64.encodebytes(data).decode(), "a.pdf"))
    assert "[UNMAPPED_BLOB_PII_REDACTED]" in sent


def test_a_snake_case_media_type_says_a_gemini_part_is_text(httpx_mock, vk):
    text = ("Größe und Maße der Tür: überprüfen. äöüÄÖÜß " * 20 + EMAIL).encode("cp1252")
    encoded = base64.b64encode(text).decode()
    part = {"inline_data": {"mime_type": "text/plain", "data": encoded, "display_name": "a"}}
    _status, sent = _post(httpx_mock, vk, _parts(part))
    received = base64.b64decode(_longest(json.loads(sent))).decode("cp1252")
    assert EMAIL not in received and received.startswith("Größe und Maße")


@pytest.mark.parametrize("prefix", ["requests", "batch", "generateContentRequest", "system", "embedding", "response"])
def test_a_gemini_part_is_a_file_in_every_place_of_a_part(httpx_mock, vk, prefix):
    data = _binary("png", 3_000)
    encoded = base64.b64encode(data).decode()
    part = _parts({"inlineData": {"mimeType": "image/png", "data": encoded, "displayName": "a"}})
    content = part["contents"][0]
    body = {
        "requests": {"requests": [part]},
        "batch": {"batch": {"input_config": {"requests": {"requests": [{"request": part}]}}}},
        "generateContentRequest": {"generateContentRequest": part},
        "system": {**part, "systemInstruction": content},
        "embedding": {"content": content},
        "response": _parts({"functionResponse": {"name": "f", "parts": content["parts"]}}),
    }[prefix]
    _status, sent = _post(httpx_mock, vk, body)
    assert json.loads(sent) == body
