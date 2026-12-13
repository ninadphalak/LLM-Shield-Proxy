"""The Tier 1 formats added in 1.9.0 change what is found in text, not how encoded data is handled.

Base64, percent-encoded and HTML-entity text is decoded and checked with the 1.8.0 formats.
The edge check of a blob, and of a file sent as a data: URI, decides as 1.8.0 decided. A
media field is recognised as 1.8.0 recognised it. So a string 1.8.0 forwarded byte for byte there is forwarded byte for byte,
and one 1.8.0 replaced is replaced.

Each test sends a request through the proxy to a stub provider.
"""

from __future__ import annotations

import base64
import json
import struct
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
MARKER = "[UNMAPPED_BLOB_PII_REDACTED]"
PHOTO = Path(__file__).parent / "fixtures" / "media" / "comment_email.jpg"

client = TestClient(app)


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "warn")


def _send(body: dict, httpx_mock) -> tuple[dict, list]:
    """(the JSON body the provider received, the edge_scan values of unmapped-blob records)."""
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    with patch("llm_shield_proxy.engines.pii_engine.AuditLogger.log_unmapped_blob") as logged:
        response = client.post("/v1/chat/completions", headers=BYOK, json=body)
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content), [c.kwargs["edge_scan"] for c in logged.call_args_list]


def _photo_with_comment(comment: str) -> str:
    """The fixture photo, its comment segment replaced by `comment`, as a data: URI."""
    photo = PHOTO.read_bytes()
    start = photo.index(b"\xff\xfe")
    end = start + 2 + struct.unpack(">H", photo[start + 2 : start + 4])[0]
    body = comment.encode()
    photo = photo[:start] + b"\xff\xfe" + struct.pack(">H", len(body) + 2) + body + photo[end:]
    return "data:image/jpeg;base64," + base64.b64encode(photo).decode()


def _in_metadata(value: str) -> dict:
    return {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}], "metadata": {"note": value}}


# A file's text with a value that 1.8.0 counted, next to a format added in 1.9.0 that starts
# a longer or earlier match over it. The 1.8.0 value must still replace the file.
COUNTED_IN_1_8 = {
    "phone with an extension": "Call 415-555-0134 x12 for help",
}


@pytest.mark.parametrize("name", sorted(COUNTED_IN_1_8))
def test_a_file_whose_text_held_a_value_1_8_counted_is_still_replaced(name, httpx_mock):
    sent, logged = _send(_in_metadata(_photo_with_comment(COUNTED_IN_1_8[name])), httpx_mock)

    assert sent["metadata"]["note"] == MARKER
    assert logged == ["pii_found"]


# Formats added in 1.9.0 do not count in a file's text: the file is forwarded byte for
# byte, as 1.8.0 forwarded it.
@pytest.mark.parametrize(
    "comment",
    [
        "Call +44 20 7946 0958 now",
        "id 536 22 8147 end",
        "Call 555-0134x12",
        "ids 219-09-1000-219-09-1001 end",
    ],
    ids=["international phone", "spaced ssn shape", "extension only", "ssns joined by a dash"],
)
def test_a_file_whose_text_holds_only_a_newer_format_goes_out_as_in_1_8(comment, httpx_mock):
    uri = _photo_with_comment(comment)

    sent, logged = _send(_in_metadata(uri), httpx_mock)

    assert sent["metadata"]["note"] == uri
    assert logged == ["clean"]


def test_base64_text_in_a_message_is_checked_with_the_1_8_formats(httpx_mock, monkeypatch):
    """Encoded text holding only a newer format goes out as 1.8.0 sent it; the same text in
    the clear is redacted. (The entropy tier is off: it flags the encoded text whole.)"""
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)
    encoded = base64.b64encode(b"call +33 1 42 68 53 07, ssn 536 22 8147").decode()
    plain = "call +33 1 42 68 53 07, ssn 536 22 8147"

    sent, _ = _send({"model": "gpt-4o", "messages": [{"role": "user", "content": f"{encoded} | {plain}"}]}, httpx_mock)

    forwarded = sent["messages"][0]["content"]
    assert forwarded.startswith(encoded + " | "), forwarded
    assert "42 68 53 07" not in forwarded and "536 22 8147" not in forwarded, forwarded


def test_a_media_field_is_recognised_as_in_1_8(httpx_mock, monkeypatch):
    """Short one-case audio bytes that only a newer format reads as a value are still read as
    a media payload. Bytes that is_binary() does not prove binary are text: the phone number
    in them is replaced. REFERENCE_FIELD_SCAN=off forwards them as sent, as 1.11.0 did."""
    data = "4155552671x20400"
    body = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": [{"type": "input_audio", "input_audio": {"data": data, "format": "wav"}}]}],
    }

    sent, _ = _send(body, httpx_mock)
    audio = sent["messages"][0]["content"][0]["input_audio"]
    assert set(audio) == {"data", "format"} and audio["format"] == "wav"
    assert "4155552671" not in audio["data"]

    monkeypatch.setattr(settings, "REFERENCE_FIELD_SCAN", "off")
    sent, _ = _send(body, httpx_mock)
    assert sent["messages"][0]["content"][0]["input_audio"]["data"] == data
