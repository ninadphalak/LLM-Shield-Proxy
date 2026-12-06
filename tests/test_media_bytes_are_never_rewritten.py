"""A file sent as a base64 `data:` URI reaches the provider byte for byte.

1.8.0 started reading base64 `data:` URIs outside the known media fields, so that text
behind a `data:` prefix is scanned. A payload counted as binary only when at most 75 percent
of its bytes were printable. A PDF's objects and cross-reference table are ASCII, so a small
or uncompressed PDF counted as text. Its bytes are not UTF-8, and the fallback then scanned
the whole URI as one string: the entropy tier replaced the base64 as a secret. A Responses
`input_file` PDF reached the provider as `data:application/pdf;base64,ref_...`, and an
ASCII-only PDF had its byte offsets replaced by card and phone placeholders.

Now a payload that starts with a known file signature is a file: it is never scanned as text.
Outside a media field it is a blob, like other binary: UNMAPPED_BLOB_POLICY, the edge check
and the audit record apply, so a value at its edges still replaces it with a marker, as on
8f0507a. Text behind a `data:` prefix is still decoded, scanned and rebuilt.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import struct
import wave
import zlib
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.ext_proc_pb import HttpBody, ProcessingRequest
from llm_shield_proxy.api.grpc_service import ExtProcService
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

GATEWAY = "https://llm-gateway.example.net"
FIXTURES = Path(__file__).parent / "fixtures" / "media"
EMAIL = "lena.fischer@example.com"
PHONE = "415-555-0134"

client = TestClient(app)


def _ascii_pdf() -> bytes:
    """A valid PDF that is ASCII only and holds no personal data (written by hand, no library)."""
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
    ]
    stream = "BT /F1 12 Tf 72 720 Td (Quarterly revenue: Q1 100, Q2 140) Tj ET"
    objects.append(f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream")
    out, offsets = "%PDF-1.4\n", []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n{body}\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n" + "".join(f"{o:010d} 00000 n \n" for o in offsets)
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R "
        "/ID [<9f86d081884c7d659a2feaa0c55ad015><a3c2b1f09e8d7c6b5a4f3e2d1c0b9a87>] >>\n"
        f"startxref\n{xref}\n%%EOF\n"
    )
    return out.encode("ascii")


def _png() -> bytes:
    """A 16 x 16 grey PNG, written with zlib."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    rows = b"".join(b"\x00" + bytes([128]) * 16 for _ in range(16))
    header = struct.pack(">IIBBBBB", 16, 16, 8, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def _wav() -> bytes:
    """One second of 8-bit near-silence: almost every byte is printable ASCII."""
    out = io.BytesIO()
    with wave.open(out, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(1)
        w.setframerate(8000)
        w.writeframes(bytes(126 + (i * 7) % 5 for i in range(8000)))
    return out.getvalue()


FILES = {
    "pdf-reportlab-compressed": ("application/pdf", (FIXTURES / "reportlab_compressed.pdf").read_bytes()),
    "pdf-reportlab-uncompressed": ("application/pdf", (FIXTURES / "reportlab_uncompressed.pdf").read_bytes()),
    "pdf-pdftex": ("application/pdf", (FIXTURES / "pdftex.pdf").read_bytes()),
    "pdf-qpdf-object-streams": ("application/pdf", (FIXTURES / "qpdf_object_streams.pdf").read_bytes()),
    "pdf-qpdf-qdf": ("application/pdf", (FIXTURES / "qpdf_qdf.pdf").read_bytes()),
    "pdf-ascii-no-personal-data": ("application/pdf", _ascii_pdf()),
    "png": ("image/png", _png()),
    "jpeg-email-in-comment": ("image/jpeg", (FIXTURES / "comment_email.jpg").read_bytes()),
    "gif": ("image/gif", (FIXTURES / "tiny.gif").read_bytes()),
    "bmp": ("image/bmp", (FIXTURES / "grey.bmp").read_bytes()),
    "wav-8bit": ("audio/wav", _wav()),
    "mp3": ("audio/mpeg", (FIXTURES / "sine.mp3").read_bytes()),
}


@pytest.fixture
def vk(monkeypatch, request):
    key = f"vk-media-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GATEWAY)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.setattr(settings, name, None)
    monkeypatch.setattr(settings, "DEFAULT_UPSTREAM_PROVIDER", "openai")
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


def _uri(media_type: str, raw: bytes) -> str:
    return f"data:{media_type};base64," + base64.b64encode(raw).decode()


def _wrapped(uri: str) -> str:
    prefix, payload = uri.split(",", 1)
    return prefix + "," + "\n".join(payload[i : i + 76] for i in range(0, len(payload), 76))


CHAT = "/v1/chat/completions"
RESPONSES = "/v1/responses"
MESSAGES = "/v1/messages"
GEMINI = "/v1beta/models/gemini-2.0-flash:generateContent"


def _chat_part(part: dict, **extra) -> dict:
    content = [{"type": "text", "text": "Summarise the attachment."}, part]
    return {"model": "gpt-4o", "messages": [{"role": "user", "content": content}], **extra}


def _responses_part(part: dict) -> dict:
    content = [{"type": "input_text", "text": "Summarise the attachment."}, part]
    return {"model": "gpt-5", "input": [{"role": "user", "content": content}]}


# Placements of a data: URI: name -> (path, body builder, reader of the forwarded value).
URI_PLACEMENTS = {
    "responses input_file.file_data": (
        RESPONSES,
        lambda v: _responses_part({"type": "input_file", "filename": "a.pdf", "file_data": v}),
        lambda b: b["input"][0]["content"][1]["file_data"],
    ),
    "responses input_image.image_url": (
        RESPONSES,
        lambda v: _responses_part({"type": "input_image", "image_url": v}),
        lambda b: b["input"][0]["content"][1]["image_url"],
    ),
    "chat file.file_data": (
        CHAT,
        lambda v: _chat_part({"type": "file", "file": {"file_data": v, "filename": "a.pdf"}}),
        lambda b: b["messages"][0]["content"][1]["file"]["file_data"],
    ),
    "chat file with an unknown field": (
        CHAT,
        lambda v: _chat_part({"type": "file", "file": {"file_data": v, "filename": "a.pdf", "vendor_hint": "x"}}),
        lambda b: b["messages"][0]["content"][1]["file"]["file_data"],
    ),
    "chat image_url.url": (
        CHAT,
        lambda v: _chat_part({"type": "image_url", "image_url": {"url": v}}),
        lambda b: b["messages"][0]["content"][1]["image_url"]["url"],
    ),
    "chat image_url.url, line-wrapped": (
        CHAT,
        lambda v: _chat_part({"type": "image_url", "image_url": {"url": _wrapped(v)}}),
        lambda b: b["messages"][0]["content"][1]["image_url"]["url"],
    ),
    "content block extra field": (
        CHAT,
        lambda v: _chat_part({"type": "text", "text": "see note", "note": v}),
        lambda b: b["messages"][0]["content"][1]["note"],
    ),
    "metadata": (
        CHAT,
        lambda v: _chat_part({"type": "text", "text": "x"}, metadata={"note": v}),
        lambda b: b["metadata"]["note"],
    ),
    "unknown top-level field": (
        CHAT,
        lambda v: _chat_part({"type": "text", "text": "x"}, vendor_attachment=v),
        lambda b: b["vendor_attachment"],
    ),
}

# Placements of raw base64: name -> (path, body builder, reader).
RAW_PLACEMENTS = {
    "anthropic image source": (
        MESSAGES,
        lambda t, d: {
            "model": "claude-x",
            "max_tokens": 64,
            "messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": t, "data": d}}]}],
        },
        lambda b: b["messages"][0]["content"][0]["source"]["data"],
    ),
    "anthropic document source": (
        MESSAGES,
        lambda t, d: {
            "model": "claude-x",
            "max_tokens": 64,
            "messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "base64", "media_type": t, "data": d}}]}],
        },
        lambda b: b["messages"][0]["content"][0]["source"]["data"],
    ),
    "gemini inlineData": (
        GEMINI,
        lambda t, d: {"contents": [{"role": "user", "parts": [{"text": "x"}, {"inlineData": {"mimeType": t, "data": d}}]}]},
        lambda b: b["contents"][0]["parts"][1]["inlineData"]["data"],
    ),
    "chat input_audio": (
        CHAT,
        lambda t, d: _chat_part({"type": "input_audio", "input_audio": {"data": d, "format": t.split("/")[1]}}),
        lambda b: b["messages"][0]["content"][1]["input_audio"]["data"],
    ),
}


def _forward(httpx_mock, vk, path: str, body: dict) -> tuple:
    """(status, the JSON body the provider received or None, the edge_scan audit values)."""
    httpx_mock.add_response(method="POST", url=f"{GATEWAY}{path}", json={"ok": True}, is_optional=True)
    with patch("llm_shield_proxy.engines.pii_engine.AuditLogger.log_unmapped_blob") as logged:
        response = client.post(path, headers=vk, json=body)
    requests = httpx_mock.get_requests()
    sent = json.loads(requests[0].content) if requests else None
    return response.status_code, sent, [call.kwargs.get("edge_scan") for call in logged.call_args_list]


MARKER = "[UNMAPPED_BLOB_PII_REDACTED]"
# Placements the media shapes claim: no blob handling, the bytes always go out unchanged.
MEDIA_PLACEMENTS = {"responses input_image.image_url", "chat file.file_data", "chat image_url.url"}
# Files whose readable text in the first or last 4 KB holds an email, an SSN, a card or a
# phone number: the JPEG's comment, and the two PDFs whose page text ("Invoice for ...,
# <email>, <phone>") is stored uncompressed. Outside a media field they are replaced by the
# marker. Never rewritten in part. The QDF PDF's cross-reference table, which the 8f0507a
# edge check read as card numbers, no longer counts.
EDGE_HITS = {"jpeg-email-in-comment", "pdf-reportlab-uncompressed", "pdf-qpdf-qdf"}


def _expected(placement: str, name: str, value: str) -> str:
    return MARKER if placement not in MEDIA_PLACEMENTS and name in EDGE_HITS else value


@pytest.mark.parametrize("placement", list(URI_PLACEMENTS))
@pytest.mark.parametrize("name", list(FILES))
def test_a_file_in_a_data_uri_is_forwarded_whole_or_replaced_whole(httpx_mock, vk, placement, name):
    media_type, raw = FILES[name]
    path, build, read = URI_PLACEMENTS[placement]
    uri = _uri(media_type, raw)
    body = build(uri)

    status, sent, _ = _forward(httpx_mock, vk, path, body)

    assert status == 200
    assert read(sent) == _expected(placement, name, read(body))


@pytest.mark.parametrize("placement", sorted(set(URI_PLACEMENTS) - MEDIA_PLACEMENTS))
def test_an_email_in_a_jpeg_comment_does_not_reach_the_provider_outside_a_media_field(httpx_mock, vk, placement):
    path, build, read = URI_PLACEMENTS[placement]

    _, sent, logged = _forward(httpx_mock, vk, path, build(_uri(*FILES["jpeg-email-in-comment"])))

    assert EMAIL not in json.dumps(sent)
    assert read(sent) == MARKER
    assert logged == ["pii_found"]


@pytest.mark.parametrize("placement", list(RAW_PLACEMENTS))
@pytest.mark.parametrize("name", list(FILES))
def test_a_file_in_a_raw_base64_media_field_is_forwarded_byte_for_byte(httpx_mock, vk, placement, name):
    media_type, raw = FILES[name]
    path, build, read = RAW_PLACEMENTS[placement]
    data = base64.b64encode(raw).decode()

    status, sent, _ = _forward(httpx_mock, vk, path, build(media_type, data))

    assert status == 200
    assert read(sent) == data


@pytest.mark.parametrize("name", list(FILES))
def test_a_file_in_a_data_uri_is_forwarded_byte_for_byte_through_ext_proc(name):
    media_type, raw = FILES[name]
    uri = _uri(media_type, raw)
    body = _responses_part({"type": "input_file", "filename": "a.pdf", "file_data": uri})

    class _Stream:
        def __init__(self, requests):
            self.requests, self.responses = requests, []

        async def recv_message(self):
            return self.requests.pop(0) if self.requests else None

        async def send_message(self, response):
            self.responses.append(response)

    stream = _Stream([ProcessingRequest(request_body=HttpBody(body=json.dumps(body).encode(), end_of_stream=True))])
    asyncio.run(ExtProcService().process(stream))  # type: ignore[arg-type]

    sent = json.loads(stream.responses[0].request_body.response.body_mutation.body)
    assert sent["input"][0]["content"][1]["file_data"] == _expected("responses input_file.file_data", name, uri)


@pytest.mark.parametrize(
    ("policy", "status", "scans"), [("skip", 200, []), ("warn", 200, ["clean"]), ("block", 413, [None])]
)
def test_a_file_outside_a_media_field_follows_the_blob_policy(httpx_mock, vk, monkeypatch, policy, status, scans):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    uri = _uri(*FILES["pdf-reportlab-compressed"])
    path, build, read = URI_PLACEMENTS["responses input_file.file_data"]

    got, sent, logged = _forward(httpx_mock, vk, path, build(uri))

    assert got == status
    if status == 200:
        assert read(sent) == uri
    assert logged == scans


def test_personal_data_in_a_file_uri_prefix_does_not_reach_the_provider(httpx_mock, vk):
    raw = FILES["pdf-reportlab-compressed"][1]
    payload = base64.b64encode(raw).decode()
    path, build, read = URI_PLACEMENTS["responses input_file.file_data"]

    _, sent, _ = _forward(httpx_mock, vk, path, build(f"data:application/pdf;name={EMAIL};base64,{payload}"))

    assert EMAIL not in json.dumps(sent)
    assert read(sent) == MARKER


# Text behind a data: prefix is still found, in every shape 1.8.0 catches.
TEXT = f"Notes: write to {EMAIL} or call +1 {PHONE}.\n" * 3


def _b64(text: str, urlsafe: bool = False, pad: bool = True) -> str:
    encoded = (base64.urlsafe_b64encode if urlsafe else base64.b64encode)(text.encode()).decode()
    return encoded if pad else encoded.rstrip("=")


SMUGGLED = {
    "image type, base64 of text": f"data:image/png;base64,{_b64(TEXT)}",
    "pdf type, base64 of text": f"data:application/pdf;base64,{_b64(TEXT)}",
    "url-safe, padded": f"data:image/png;base64,{_b64(TEXT + '??>>', urlsafe=True)}",
    "url-safe, unpadded": f"data:image/png;base64,{_b64(TEXT + '??>', urlsafe=True, pad=False)}",
    "wrapped with LF": _wrapped(f"data:image/png;base64,{_b64(TEXT)}"),
    "wrapped with CRLF": _wrapped(f"data:image/png;base64,{_b64(TEXT)}").replace("\n", "\r\n"),
    "upper case": f"DATA:IMAGE/PNG;BASE64,{_b64(TEXT)}",
    "extra parameters": f"data:image/png;name=a.png;charset=utf-8;base64,{_b64(TEXT)}",
    "text starting BM": f"data:image/bmp;base64,{_b64('BMW fleet. ' + TEXT)}",
    "text starting RIFF": f"data:audio/wav;base64,{_b64('RIFF notes. ' + TEXT)}",
    "text starting ID3": f"data:audio/mpeg;base64,{_b64('ID3 tags. ' + TEXT)}",
    "not base64": f"data:text/plain;base64, {TEXT}",
    "percent-encoded": "data:text/plain," + "".join(f"%{b:02X}" for b in TEXT.encode()),
}


@pytest.mark.parametrize("placement", ["responses input_file.file_data", "metadata", "content block extra field"])
@pytest.mark.parametrize("shape", list(SMUGGLED))
def test_text_behind_a_data_prefix_is_still_redacted(httpx_mock, vk, placement, shape):
    path, build, read = URI_PLACEMENTS[placement]

    status, sent, _ = _forward(httpx_mock, vk, path, build(SMUGGLED[shape]))

    assert status == 200
    forwarded = read(sent)
    payload = forwarded.split(",", 1)[1]
    compact = payload.replace("\r", "").replace("\n", "")
    try:
        decoded = base64.b64decode(compact + "=" * (-len(compact) % 4), altchars=b"-_" if "-" in compact or "_" in compact else None)
        text = decoded.decode("utf-8", errors="replace")
    except ValueError:
        text = ""
    for value in (EMAIL, PHONE):
        assert value not in forwarded and value not in text


LATIN1 = f"Notes for José: email {EMAIL}, phone +1 {PHONE}\n".encode("latin-1")


def test_latin1_text_declared_as_text_is_scanned_and_kept_in_latin1(httpx_mock, vk):
    path, build, read = URI_PLACEMENTS["responses input_file.file_data"]

    _, sent, _ = _forward(httpx_mock, vk, path, build(_uri("text/plain", LATIN1)))

    forwarded = read(sent)
    assert forwarded.startswith("data:text/plain;base64,")
    decoded = base64.b64decode(forwarded.split(",", 1)[1])
    assert EMAIL.encode() not in decoded and PHONE.encode() not in decoded
    assert decoded.startswith("Notes for Jos\xe9: email ".encode("latin-1"))


def test_latin1_text_declared_as_binary_is_a_blob_and_its_edges_are_checked(httpx_mock, vk):
    """Not proven to be text: never scanned as a string. The edge check still sees a short file."""
    path, build, read = URI_PLACEMENTS["responses input_file.file_data"]

    _, sent, logged = _forward(httpx_mock, vk, path, build(_uri("application/octet-stream", LATIN1)))

    assert read(sent) == "[UNMAPPED_BLOB_PII_REDACTED]"
    assert logged == ["pii_found"]


def test_utf16_text_declared_as_text_is_scanned(httpx_mock, vk):
    path, build, read = URI_PLACEMENTS["metadata"]
    utf16 = f"Notes: email {EMAIL}, phone +1 {PHONE}\n".encode("utf-16")

    _, sent, _ = _forward(httpx_mock, vk, path, build(_uri("text/plain", utf16)))

    decoded = base64.b64decode(read(sent).split(",", 1)[1]).decode("utf-16")
    assert EMAIL not in decoded and PHONE not in decoded
    assert decoded.startswith("Notes: email ")


# Where the walk has no blob handling (tool definitions, replayed text such as a nested
# `text`), a data: URI is scanned as on 1.7.3, whatever its first bytes. Text hidden behind a
# file signature there is found, and UNMAPPED_BLOB_POLICY does not apply.
NO_BLOB_HANDLING = {
    "tool definition": (
        lambda v: _chat_part(
            {"type": "text", "text": "x"},
            tools=[{"type": "function", "function": {"name": "f", "description": v, "parameters": {"type": "object"}}}],
        ),
        lambda b: b["tools"][0]["function"]["description"],
    ),
    "nested text key": (
        lambda v: _chat_part({"type": "text", "text": "x", "extra": {"text": v}}),
        lambda b: b["messages"][0]["content"][1]["extra"]["text"],
    ),
}
SSN = "123-45-6789"


@pytest.mark.parametrize("placement", list(NO_BLOB_HANDLING))
@pytest.mark.parametrize("policy", ["skip", "warn", "block"])
def test_text_behind_a_file_signature_is_scanned_where_there_is_no_blob_handling(
    httpx_mock, vk, monkeypatch, placement, policy
):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    build, read = NO_BLOB_HANDLING[placement]
    uri = _uri("application/pdf", f"%PDF-1.7\nContact {EMAIL} SSN {SSN}".encode())

    status, sent, logged = _forward(httpx_mock, vk, CHAT, build(uri))

    assert status == 200
    forwarded = read(sent)
    decoded = base64.b64decode(forwarded.split(",", 1)[1]).decode()
    assert decoded.startswith("%PDF-1.7\nContact ")
    for value in (EMAIL, SSN):
        assert value not in forwarded and value not in decoded
    assert logged == []


# Every signature the docs list. The tail is ASCII text, so without the signature rule the
# payload is text: scanned, with no blob audit record. As a file it is a blob: edge-checked
# (clean) and recorded.
SIGNATURE_HEADS = {
    "pdf": b"%PDF-1.7\n",
    "postscript": b"%!PS-Adobe-3.0\n",
    "png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    "jpeg": b"\xff\xd8\xff\xe0\x00\x10JFIF",
    "gif": b"GIF89a\x10\x00\x10\x00",
    "bmp": b"BM\x36\x10\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00",
    "tiff little-endian": b"II*\x00\x08\x00\x00\x00",
    "tiff big-endian": b"MM\x00*\x00\x00\x00\x08",
    "webp": b"RIFF\x24\x00\x00\x00WEBPVP8 ",
    "wav": b"RIFF\x24\x00\x00\x00WAVEfmt ",
    "avi": b"RIFF\x24\x00\x00\x00AVI LIST",
    "zip, docx, xlsx": b"PK\x03\x04\x14\x00\x00\x00",
    "empty zip": b"PK\x05\x06\x00\x00",
    "ole2 doc, xls": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    "gzip": b"\x1f\x8b\x08\x00",
    "7z": b"7z\xbc\xaf\x27\x1c\x00\x04",
    "rar": b"Rar!\x1a\x07\x01\x00",
    "xz": b"\xfd7zXZ\x00\x00\x04",
    "zstd": b"\x28\xb5\x2f\xfd\x04\x00",
    "bzip2": b"BZh91AY&SY",
    "ogg": b"OggS\x00\x02\x00\x00",
    "flac": b"fLaC\x00\x00\x00\x22",
    "mp3 with id3": b"ID3\x04\x00\x00\x00\x00",
    "mp3 frame": b"\xff\xfb\x90\x64",
    "aac adts": b"\xff\xf1\x50\x80",
    "mp4, mov, heic": b"\x00\x00\x00\x18ftypmp42",
    "webm, mkv": b"\x1a\x45\xdf\xa3\x01\x00",
    "wasm": b"\x00asm\x01\x00\x00\x00",
    "sqlite": b"SQLite format 3\x00",
    "tar": b"notes.txt".ljust(257, b"\x00") + b"ustar\x0000",
}


@pytest.mark.parametrize("fmt", list(SIGNATURE_HEADS))
def test_every_listed_file_signature_keeps_the_bytes(httpx_mock, vk, fmt):
    raw = SIGNATURE_HEADS[fmt] + b" lorem ipsum dolor sit amet, consectetur adipiscing elit\n" * 40
    uri = _uri("application/octet-stream", raw)
    path, build, read = URI_PLACEMENTS["metadata"]

    status, sent, logged = _forward(httpx_mock, vk, path, build(uri))

    assert status == 200
    assert read(sent) == uri
    assert logged == ["clean"]


def _jpeg_with_comment(comment: str) -> bytes:
    body = comment.encode()
    return b"\xff\xd8\xff\xfe" + struct.pack(">H", len(body) + 2) + body + b"\xff\xd9"


# An MRN or an IPv4 address in a file's readable text counts like an email. The first text
# is the review's: its "123-45-6A" is not an MRN shape, the address alone is caught.
@pytest.mark.parametrize(
    "comment",
    ["Patient MRN: 123-45-6A, imaged from 10.0.5.23", "Patient MRN: 123-45-67A, imaged at ward 4"],
    ids=["ip", "mrn"],
)
@pytest.mark.parametrize(("policy", "status"), [("warn", 200), ("block", 413)])
def test_an_mrn_or_ip_address_in_a_jpeg_comment_does_not_reach_the_provider(
    httpx_mock, vk, monkeypatch, comment, policy, status
):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", policy)
    path, build, read = URI_PLACEMENTS["metadata"]

    got, sent, logged = _forward(httpx_mock, vk, path, build(_uri("image/jpeg", _jpeg_with_comment(comment))))

    assert got == status
    if status == 200:
        assert read(sent) == MARKER
        assert logged == ["pii_found"]
    else:
        assert sent is None


def test_version_numbers_in_a_file_are_not_ip_addresses(httpx_mock, vk):
    path, build, read = URI_PLACEMENTS["metadata"]
    uri = _uri("image/jpeg", _jpeg_with_comment("Made with tool v10.0.5.23, schema 1.2.3.4.5"))

    _, sent, logged = _forward(httpx_mock, vk, path, build(uri))

    assert read(sent) == uri
    assert logged == ["clean"]


def _photo_with_comment(comment: str) -> bytes:
    """The fixture photo with its comment segment (the email) replaced by `comment`."""
    photo = (FIXTURES / "comment_email.jpg").read_bytes()
    start = photo.index(b"\xff\xfe")
    end = start + 2 + struct.unpack(">H", photo[start + 2 : start + 4])[0]
    body = comment.encode()
    return photo[:start] + b"\xff\xfe" + struct.pack(">H", len(body) + 2) + body + photo[end:]


# An IPv6 address in a file's readable text counts when it is written in full, keeps three
# or more groups, or has an IPv4 tail that passes the IPv4 rule.
IPV6_IN_A_COMMENT = {
    "eight groups": "Uploaded from 2001:0db8:85a3:0000:0000:8a2e:0370:7334",
    "compressed": "Uploaded from 2001:db8:85a3::8a2e:370:7334",
    "compressed, three groups": "Uploaded from 2001:db8::1",
    "at the end of a sentence": "Uploaded from 2001:db8:85a3::8a2e:370:7334.",
    "link-local with zone": "Uploaded from fe80::1ff:fe23:4567:890a%eth0",
    "ipv4-mapped": "Uploaded from ::ffff:192.0.2.5",
    "ipv4-mapped with port": "Uploaded from ::ffff:192.0.2.5:52344",
    "java socket address": "Uploaded from /2001:db8:0:0:0:0:0:1:8080",
}


@pytest.mark.parametrize("name", list(IPV6_IN_A_COMMENT))
@pytest.mark.parametrize("placement", sorted(set(URI_PLACEMENTS) - MEDIA_PLACEMENTS))
def test_an_ipv6_address_in_a_jpeg_comment_does_not_reach_the_provider(httpx_mock, vk, placement, name):
    path, build, read = URI_PLACEMENTS[placement]
    uri = _uri("image/jpeg", _photo_with_comment(IPV6_IN_A_COMMENT[name]))

    _, sent, logged = _forward(httpx_mock, vk, path, build(uri))

    assert read(sent) == MARKER
    assert logged == ["pii_found"]


def test_an_ipv6_address_in_a_jpeg_comment_is_refused_under_block(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    path, build, _ = URI_PLACEMENTS["metadata"]
    uri = _uri("image/jpeg", _photo_with_comment(IPV6_IN_A_COMMENT["compressed"]))

    status, sent, _ = _forward(httpx_mock, vk, path, build(uri))

    assert status == 413
    assert sent is None


# Short colon runs that compressed image data holds (the shapes seen in PNGs: "1a2::",
# "a1::234", "2024::", "::1234"), two-group forms, and an IPv4 tail that fails the IPv4 rule.
@pytest.mark.parametrize(
    "comment",
    [
        "frame 1a2:: a1::234 2024:: ::1234 end",
        "ratio 1:2:: and ::1:2 and 1::2",
        "mapped ::ffff:10.0.5.023 end",
    ],
    ids=["png noise shapes", "two groups", "ipv4 tail fails the ipv4 rule"],
)
def test_short_colon_runs_in_a_file_are_not_ip_addresses(httpx_mock, vk, comment):
    path, build, read = URI_PLACEMENTS["metadata"]
    uri = _uri("image/jpeg", _photo_with_comment(comment))

    _, sent, logged = _forward(httpx_mock, vk, path, build(uri))

    assert read(sent) == uri
    assert logged == ["clean"]


def test_the_same_short_forms_are_still_redacted_in_message_text(httpx_mock, vk):
    """The file rule is stricter only inside a file: in text the detector is unchanged."""
    path, build, _ = URI_PLACEMENTS["metadata"]
    text = "hosts 2001:db8::1 and ::ffff:192.0.2.5 are down"
    body = build("x")
    body["messages"][0]["content"][0]["text"] = text

    _, sent, _ = _forward(httpx_mock, vk, path, body)

    forwarded = sent["messages"][0]["content"][0]["text"]
    assert "2001:db8::1" not in forwarded and "192.0.2.5" not in forwarded
