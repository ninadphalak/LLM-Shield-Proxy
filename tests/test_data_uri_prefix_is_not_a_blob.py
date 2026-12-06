"""A `data:...;base64,` prefix does not make a string an attachment.

Any string that started with `data:<type>;base64,` was treated as a blob in the fields the
deep walk handles (`metadata`, `user`, Gemini text parts, unknown fields, extra fields on a
content block), and a blob that is a data URI was forwarded before the edge probe and before
the audit record. So `"data:text/plain;base64, contact jane@..."` reached the provider in
clear with the default settings and nothing was recorded.

Now a data URI is an attachment only when its payload is strict base64 that encodes binary.
Then it gets the blob policy, the edge probe and the audit record like any other blob. A
base64 data URI of text is decoded and its text scanned (refused under
UNMAPPED_BLOB_POLICY=block); anything else is text. Media in media fields is unchanged.
"""

from __future__ import annotations

import base64
import json
import random
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI = "https://api.openai.com"
GEMINI = "https://generativelanguage.googleapis.com"
EMAIL = "jane.doe@example.com"
SSN = "219-09-9999"
CARD = "4111111111111111"
VALUES = (EMAIL, SSN, CARD)
FAKE_URI = f"data:text/plain;base64, contact {EMAIL} ssn {SSN} card {CARD}"
CSV_URI = "data:text/csv;base64," + base64.b64encode(
    f"name,email,ssn\nJane,{EMAIL},{SSN}\n".encode() + b"row,x,y\n" * 2000
).decode()
CLEAN_CSV_URI = "data:text/csv;base64," + base64.b64encode(b"a,b\n1,2\n" * 50).decode()
PNG_URI = "data:image/png;base64," + base64.b64encode(
    b"\x89PNG\r\n\x1a\n" + random.Random(7).randbytes(48 * 1024)
).decode()
PDF_URI = "data:application/pdf;base64," + base64.b64encode(
    b"%PDF-1.7\n" + random.Random(8).randbytes(48 * 1024)
).decode()

client = TestClient(app)


@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-datauri-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    for name in ("OPENAI_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.setattr(settings, name, None)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", True)
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", True)
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "warn")
    return {"Authorization": f"Bearer {key}"}


def _chat(**extra) -> dict:
    return {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], **extra}


def _block_extra(value: str) -> dict:
    return {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [{"type": "text", "text": "hi", "note": value}]}],
    }


def _gemini(value: str) -> dict:
    return {"contents": [{"role": "user", "parts": [{"text": value}]}]}


# field name -> (upstream base, path, body builder)
FIELDS = {
    "metadata.note": (OPENAI, "/v1/chat/completions", lambda v: _chat(metadata={"note": v})),
    "user": (OPENAI, "/v1/chat/completions", lambda v: _chat(user=v)),
    "unknown top-level field": (OPENAI, "/v1/chat/completions", lambda v: _chat(vendor_note=v)),
    "content block extra field": (OPENAI, "/v1/chat/completions", _block_extra),
    "Gemini text part": (GEMINI, "/v1beta/models/gemini-2.0-flash:generateContent", _gemini),
    "Cohere message": (OPENAI, "/v1/chat", lambda v: {"model": "command-r", "message": v}),
}


def _send(httpx_mock, vk, monkeypatch, field: str, value: str, *, stream: bool = False):
    base, path, build = FIELDS[field]
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", base)
    body = build(value)
    if stream:
        body["stream"] = True
    httpx_mock.add_response(method="POST", url=f"{base}{path}", json={"ok": True}, is_optional=True)
    with patch("llm_shield_proxy.engines.pii_engine.AuditLogger.log_unmapped_blob") as logged:
        response = client.post(path, headers=vk, json=body)
    requests = httpx_mock.get_requests()
    sent = requests[0].content.decode() if requests else None
    return response, sent, [call.kwargs.get("edge_scan") for call in logged.call_args_list]


@pytest.mark.parametrize("field", list(FIELDS))
@pytest.mark.parametrize("policy", ["skip", "warn", "block"])
@pytest.mark.parametrize("failure_mode", ["FAIL_CLOSED", "FAIL_OPEN"])
def test_a_data_prefix_in_front_of_text_is_scanned(httpx_mock, vk, monkeypatch, field, policy, failure_mode):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", failure_mode)

    response, sent, _ = _send(httpx_mock, vk, monkeypatch, field, FAKE_URI)

    assert response.status_code == 200
    assert not [value for value in VALUES if value in sent]


@pytest.mark.parametrize("field", list(FIELDS))
@pytest.mark.parametrize("stream", [False, True])
def test_a_base64_text_data_uri_is_decoded_and_scanned(httpx_mock, vk, monkeypatch, field, stream):
    response, sent, _ = _send(httpx_mock, vk, monkeypatch, field, CSV_URI, stream=stream)

    assert response.status_code == 200
    forwarded = _find_data_uri(json.loads(sent), "data:text/csv;base64,")
    decoded = base64.b64decode(forwarded.split(",", 1)[1]).decode()
    assert EMAIL not in decoded and SSN not in decoded
    assert decoded.startswith("name,email,ssn\nJane,")
    assert decoded.endswith("row,x,y\n")


@pytest.mark.parametrize("field", list(FIELDS))
def test_a_base64_text_data_uri_is_refused_under_block(httpx_mock, vk, monkeypatch, field):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")

    response, sent, _ = _send(httpx_mock, vk, monkeypatch, field, CSV_URI)

    assert response.status_code == 413
    assert sent is None


def test_a_clean_text_data_uri_is_forwarded_unchanged(httpx_mock, vk, monkeypatch):
    _, sent, _ = _send(httpx_mock, vk, monkeypatch, "metadata.note", CLEAN_CSV_URI)

    assert json.loads(sent)["metadata"]["note"] == CLEAN_CSV_URI


@pytest.mark.parametrize("uri", [PNG_URI, PDF_URI], ids=["png", "pdf"])
@pytest.mark.parametrize(
    ("policy", "status", "scans"),
    # block: the route writes the record. warn: a PNG or PDF signature makes it a file, which is
    # never rewritten, so no edge check runs (test_media_bytes_are_never_rewritten.py).
    [("skip", 200, []), ("warn", 200, ["not_run"]), ("block", 413, [None])],
)
def test_a_binary_data_uri_in_an_unclaimed_field_follows_the_blob_policy(
    httpx_mock, vk, monkeypatch, uri, policy, status, scans
):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)

    response, sent, logged = _send(httpx_mock, vk, monkeypatch, "metadata.note", uri)

    assert response.status_code == status
    if status == 200:
        assert json.loads(sent)["metadata"]["note"] == uri
    assert logged == scans


def test_a_binary_data_uri_whose_edge_carries_a_value_is_replaced(httpx_mock, vk, monkeypatch):
    uri = "data:application/octet-stream;base64," + base64.b64encode(
        f"ssn {SSN} card 4111 1111 1111 1111 ".encode() + random.Random(9).randbytes(32 * 1024)
    ).decode()

    _, sent, logged = _send(httpx_mock, vk, monkeypatch, "metadata.note", uri)

    assert json.loads(sent)["metadata"]["note"] == "[UNMAPPED_BLOB_PII_REDACTED]"
    assert logged == ["pii_found"]


@pytest.mark.parametrize("uri", [PNG_URI, PDF_URI], ids=["png", "pdf"])
@pytest.mark.parametrize("policy", ["skip", "warn", "block"])
def test_media_in_media_fields_is_forwarded_byte_for_byte(httpx_mock, vk, monkeypatch, uri, policy):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    httpx_mock.add_response(method="POST", url=f"{OPENAI}/v1/chat/completions", json={"choices": []})
    body = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "what is this"},
                    {"type": "image_url", "image_url": {"url": uri}},
                    {"type": "file", "file": {"file_data": uri, "filename": "scan.pdf"}},
                ],
            }
        ],
    }

    response = client.post("/v1/chat/completions", headers=vk, json=body)

    assert response.status_code == 200
    parts = json.loads(httpx_mock.get_requests()[0].content)["messages"][0]["content"]
    assert parts[1]["image_url"]["url"] == uri
    assert parts[2]["file"]["file_data"] == uri


def _find_data_uri(node, prefix: str) -> str:
    if isinstance(node, str) and node.startswith(prefix):
        return node
    children = node.values() if isinstance(node, dict) else node if isinstance(node, list) else []
    for child in children:
        found = _find_data_uri(child, prefix)
        if found:
            return found
    return ""
