"""PDF and Word documents in a request are read and scanned like message text (DOCUMENT_SCAN).

Until this change a document sent inline (an Anthropic document block with a base64 source,
an OpenAI file part, a Responses input_file, a Gemini inlineData part) went to the provider
as sent, whatever it held: its bytes are binary and no detector reads inside them.

With DOCUMENT_SCAN=redact a document in which nothing is found still goes out byte for byte;
one with personal data is replaced by its text, and the request walk redacts that text. With
DOCUMENT_SCAN=block the request is refused. A document that cannot be read in full is refused
too, unless DOCUMENT_SCAN_UNREADABLE=forward. The setting is off by default.
"""

from __future__ import annotations

import base64
import copy
import io
import json
import sys
import zipfile
from typing import Dict, List, Optional
from unittest.mock import patch

import httpx
import pytest

pytest.importorskip("pypdf")

from llm_shield_proxy.core.config import request_policy_ctx, settings  # noqa: E402
from llm_shield_proxy.engines import document_scan  # noqa: E402
from llm_shield_proxy.engines.document_scan import DocumentRefused  # noqa: E402
from llm_shield_proxy.engines.masking import MaskingMode  # noqa: E402
from llm_shield_proxy.engines.pii_engine import pii_engine  # noqa: E402
from llm_shield_proxy.engines.request_scan import (  # noqa: E402
    RequestRefused,  # noqa: E402
    _scan_ext_proc_body,
    _scan_post_object,
)
from llm_shield_proxy.engines.vault import Vault  # noqa: E402
from llm_shield_proxy.observability.audit import AuditLogger  # noqa: E402

EMAIL = "bob.smith@example.com"
SSN = "123-45-6789"
CARD = "4111 1111 1111 1111"


# --- Building documents ---------------------------------------------------------------------


def _pdf(
    pages: List[List[str]],
    info: Optional[Dict[str, str]] = None,
    picture_page: bool = False,
    catalog_extra: str = "",
) -> bytes:
    """A small PDF: one text line per entry, a Helvetica page each; optionally a page that
    only draws an image."""
    objects: List[str] = [f"<< /Type /Catalog /Pages 2 0 R {catalog_extra}>>", "", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    kids: List[int] = []
    for lines in pages:
        escaped = [line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)") for line in lines]
        content = "BT /F1 12 Tf 72 720 Td 14 TL " + " ".join(f"({line}) Tj T*" for line in escaped) + " ET"
        objects.append(f"<< /Length {len(content)} >>\nstream\n{content}\nendstream")
        content_ref = len(objects)
        objects.append(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Contents {content_ref} 0 R /Resources << /Font << /F1 3 0 R >> >> >>"
        )
        kids.append(len(objects))
    if picture_page:
        pixels = "ff0000"
        objects.append(
            f"<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB "
            f"/BitsPerComponent 8 /Filter /ASCIIHexDecode /Length {len(pixels) + 1} >>\nstream\n{pixels}>\nendstream"
        )
        image_ref = len(objects)
        draw = "q 100 0 0 100 72 600 cm /Im1 Do Q"
        objects.append(f"<< /Length {len(draw)} >>\nstream\n{draw}\nendstream")
        draw_ref = len(objects)
        objects.append(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Contents {draw_ref} 0 R /Resources << /XObject << /Im1 {image_ref} 0 R >> >> >>"
        )
        kids.append(len(objects))
    objects[1] = f"<< /Type /Pages /Kids [{' '.join(f'{kid} 0 R' for kid in kids)}] /Count {len(kids)} >>"
    info_ref = None
    if info:
        objects.append("<< " + " ".join(f"/{key} ({value})" for key, value in info.items()) + " >>")
        info_ref = len(objects)
    out = b"%PDF-1.4\n"
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n{body}\nendobj\n".encode("latin-1")
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    trailer = f"/Size {len(objects) + 1} /Root 1 0 R" + (f" /Info {info_ref} 0 R" if info_ref else "")
    out += f"trailer\n<< {trailer} >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return out


def _encrypted_pdf(source: bytes, password: str) -> bytes:
    from pypdf import PdfReader, PdfWriter

    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(source)))
    writer.encrypt(user_password=password, owner_password="owner-secret", algorithm="RC4-128")
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def _paragraphs(*texts: str) -> str:
    return "".join(f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>" for text in texts)


def _docx(
    body: str = "",
    header: str = "",
    comments: str = "",
    author: str = "",
    link: str = "",
    extra: Optional[Dict[str, bytes]] = None,
    raw_document: Optional[bytes] = None,
) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        document = raw_document or (
            f'<?xml version="1.0" encoding="UTF-8"?><w:document {_W}><w:body>{body}</w:body></w:document>'
        ).encode()
        archive.writestr("word/document.xml", document)
        if header:
            archive.writestr("word/header1.xml", f"<w:hdr {_W}>{header}</w:hdr>")
        if comments:
            archive.writestr("word/comments.xml", f"<w:comments {_W}>{comments}</w:comments>")
        if author:
            archive.writestr(
                "docProps/core.xml",
                '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                f'xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>{author}</dc:creator></cp:coreProperties>',
            )
        if link:
            archive.writestr(
                "word/_rels/document.xml.rels",
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                f'<Relationship Id="rId1" Type="hyperlink" Target="{link}" TargetMode="External"/></Relationships>',
            )
        for name, data in (extra or {}).items():
            archive.writestr(name, data)
    return out.getvalue()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _anthropic(data: bytes, **block) -> dict:
    return {
        "model": "claude-sonnet-4-5",
        "max_tokens": 100,
        "messages": [
            {
                "role": "user",
                "content": [
                    {
                        "type": "document",
                        "source": {"type": "base64", "media_type": "application/pdf", "data": _b64(data)},
                        **block,
                    },
                    {"type": "text", "text": "Summarise the attached document."},
                ],
            }
        ],
    }


def _openai(data: bytes, filename: str = "statement.pdf", media_type: str = "application/pdf") -> dict:
    return {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Summarise this."},
                    {
                        "type": "file",
                        "file": {"filename": filename, "file_data": f"data:{media_type};base64,{_b64(data)}"},
                    },
                ],
            }
        ],
    }


@pytest.fixture
def scan(monkeypatch):
    monkeypatch.setattr(settings, "DOCUMENT_SCAN", "redact")
    monkeypatch.setattr(settings, "DOCUMENT_SCAN_UNREADABLE", "refuse")
    monkeypatch.setattr(settings, "DOCUMENT_SCAN_MAX_BYTES", 10 * 1024 * 1024)
    monkeypatch.setattr(settings, "DOCUMENT_SCAN_MAX_PAGES", 500)
    monkeypatch.setattr(settings, "DOCUMENT_SCAN_TIMEOUT_SECONDS", 10.0)
    return monkeypatch


def _redact(payload: dict, vault: Optional[Vault] = None) -> dict:
    return pii_engine.redact_payload(payload, vault or Vault())


# --- Off by default ---------------------------------------------------------------------------


def test_off_by_default_the_document_goes_out_as_sent():
    assert settings.model_fields["DOCUMENT_SCAN"].default == "off"
    payload = _anthropic(_pdf([[f"Contact {EMAIL}"]]))
    assert _redact(copy.deepcopy(payload)) == payload


# --- Redact -----------------------------------------------------------------------------------


def test_a_pdf_with_personal_data_is_replaced_by_its_redacted_text(scan):
    payload = _anthropic(_pdf([["Invoice 2026-114", f"Contact {EMAIL}"], [f"SSN {SSN}"]]), title="Invoice")
    vault = Vault()
    out = _redact(payload, vault)
    block = out["messages"][0]["content"][0]
    assert block["type"] == "document" and block["title"] == "Invoice"
    assert block["source"]["type"] == "text" and block["source"]["media_type"] == "text/plain"
    text = block["source"]["data"]
    assert "Invoice 2026-114" in text
    assert EMAIL not in text and SSN not in text
    # The values are in the session vault, so the reply's stand-ins are restored as usual.
    assert sum(vault.type_counters.values()) >= 2


def test_a_clean_document_goes_out_byte_for_byte(scan):
    payload = _anthropic(_pdf([["Quarterly plan", "Ship the new onboarding flow"]]))
    assert _redact(copy.deepcopy(payload)) == payload


def test_the_request_is_not_changed_in_place(scan):
    payload = _anthropic(_pdf([[f"Contact {EMAIL}"]]))
    before = copy.deepcopy(payload)
    _redact(payload)
    assert payload == before


def test_metadata_and_form_values_are_read(scan):
    payload = _anthropic(_pdf([["Nothing personal on the page"]], info={"Author": EMAIL}))
    text = _redact(payload)["messages"][0]["content"][0]["source"]["data"]
    assert EMAIL not in text


def test_an_openai_file_part_becomes_a_text_part_naming_the_file(scan):
    out = _redact(_openai(_pdf([[f"Card {CARD}"]]), filename="receipt.pdf"))
    part = out["messages"][0]["content"][1]
    assert part["type"] == "text"
    assert part["text"].startswith("File: receipt.pdf")
    assert CARD not in part["text"]


def test_a_responses_input_file_becomes_input_text(scan):
    payload = {
        "model": "gpt-4.1",
        "input": [
            {
                "role": "user",
                "content": [
                    {"type": "input_file", "filename": "a.pdf", "file_data": "data:application/pdf;base64," + _b64(_pdf([[EMAIL]]))},
                    {"type": "input_text", "text": "What is this?"},
                ],
            }
        ],
    }
    part = _redact(payload)["input"][0]["content"][0]
    assert part["type"] == "input_text" and EMAIL not in part["text"]


def test_a_gemini_inline_document_becomes_a_text_part(scan):
    payload = {
        "contents": [
            {
                "role": "user",
                "parts": [{"inlineData": {"mimeType": "application/pdf", "data": _b64(_pdf([[EMAIL]]))}}, {"text": "hi"}],
            }
        ]
    }
    part = _redact(payload)["contents"][0]["parts"][0]
    assert "inlineData" not in part and EMAIL not in part["text"]


def test_a_document_inside_a_tool_result_is_read(scan):
    payload = _anthropic(b"")
    payload["messages"][0]["content"] = [
        {
            "type": "tool_result",
            "tool_use_id": "toolu_01",
            "content": [
                {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": _b64(_pdf([[EMAIL]]))}}
            ],
        }
    ]
    nested = _redact(payload)["messages"][0]["content"][0]["content"][0]
    assert nested["source"]["type"] == "text" and EMAIL not in nested["source"]["data"]


def test_the_file_is_recognised_by_its_bytes_not_its_declared_type(scan):
    out = _redact(_openai(_pdf([[EMAIL]]), filename="notes.bin", media_type="application/octet-stream"))
    assert out["messages"][0]["content"][1]["type"] == "text"


def test_other_files_are_left_to_the_rules_that_applied_before(scan):
    png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4).decode()
    payload = {
        "model": "claude-sonnet-4-5",
        "messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png}}]}],
    }
    assert _redact(copy.deepcopy(payload)) == payload


def test_a_pdf_with_a_damaged_late_or_missing_header_is_still_read(scan):
    # Lenient readers (pypdf among them) open all three from the file's objects and trailer.
    # Until 1.13 the proxy looked only for "%PDF-" in the first 1024 bytes and sent these unread.
    pdf = _pdf([[f"Contact {EMAIL}"]])
    for name, data in {
        "damaged": b"$" + pdf[1:],
        "late": b"\x00" * 1500 + pdf,
        "missing": pdf.replace(b"%PDF-1.4\n", b""),
    }.items():
        out = _redact(_openai(data, filename="notes.bin", media_type="application/octet-stream"))
        part = out["messages"][0]["content"][1]
        assert part["type"] == "text" and EMAIL not in part["text"], name


def test_a_part_that_says_it_is_a_pdf_is_refused_when_it_cannot_be_read(scan):
    with pytest.raises(DocumentRefused) as caught:
        _redact(_anthropic(b"Plain bytes that no reader opens as a PDF"))
    assert caught.value.reason == "malformed" and caught.value.kind == "pdf"


def test_a_picture_is_not_read_as_a_pdf_for_bytes_inside_it(scan):
    png = b"\x89PNG\r\n\x1a\n" + b"pixels /Root startxref " * 10
    payload = _openai(png, filename="photo.png", media_type="image/png")
    assert _redact(copy.deepcopy(payload)) == payload


def test_a_file_that_is_both_a_pdf_and_a_word_file_is_read_as_both(scan):
    clean_word = _docx(body=_paragraphs("Agenda"))
    for data in (clean_word + _pdf([[f"Contact {EMAIL}"]]), _pdf([["Agenda"]]) + _docx(body=_paragraphs(EMAIL))):
        out = _redact(_openai(data, filename="x.docx"))
        part = out["messages"][0]["content"][1]
        assert part["type"] == "text" and EMAIL not in part["text"]


# --- Word ---------------------------------------------------------------------------------------


def test_a_word_file_is_read_body_header_comments_author_and_links(scan):
    cases = {
        "body": _docx(body=_paragraphs("Hello", f"Write to {EMAIL}")),
        "header": _docx(body=_paragraphs("Hello"), header=_paragraphs(f"SSN {SSN}")),
        "comments": _docx(body=_paragraphs("Hello"), comments=f"<w:comment>{_paragraphs(EMAIL)}</w:comment>"),
        "deleted": _docx(body=f"<w:p><w:del><w:r><w:delText>{EMAIL}</w:delText></w:r></w:del></w:p>"),
        "author": _docx(body=_paragraphs("Hello"), author=EMAIL),
        "link": _docx(body=_paragraphs("Hello"), link=f"mailto:{EMAIL}"),
    }
    for name, data in cases.items():
        out = _redact(_openai(data, filename="letter.docx"))
        part = out["messages"][0]["content"][1]
        assert part["type"] == "text", name
        assert EMAIL not in part["text"] and SSN not in part["text"], name


def test_chart_labels_glossary_and_bound_data_of_a_word_file_are_read(scan):
    extra = {
        "word/charts/chart1.xml": f'<c:chartSpace xmlns:c="urn:c"><c:v>{EMAIL}</c:v></c:chartSpace>'.encode(),
        "word/glossary/document.xml": f"<w:glossaryDocument {_W}>{_paragraphs(SSN)}</w:glossaryDocument>".encode(),
        "customXml/item1.xml": f"<root><owner>{EMAIL}</owner></root>".encode(),
    }
    for name, data in extra.items():
        out = _redact(_openai(_docx(body=_paragraphs("Hello"), extra={name: data}), filename="x.docx"))
        part = out["messages"][0]["content"][1]
        assert part["type"] == "text", name
        assert EMAIL not in part["text"] and SSN not in part["text"], name


def test_a_clean_word_file_goes_out_byte_for_byte(scan):
    payload = _openai(_docx(body=_paragraphs("Team offsite agenda", "Day one: planning")), filename="agenda.docx")
    assert _redact(copy.deepcopy(payload)) == payload


def test_a_zip_that_is_not_a_word_file_is_left_alone(scan):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("notes.txt", "nothing")
    payload = _openai(out.getvalue(), filename="bundle.zip", media_type="application/zip")
    assert _redact(copy.deepcopy(payload)) == payload


def test_a_word_file_with_bytes_before_its_zip_is_read(scan):
    # A zip reader finds the archive by the directory at its end, so bytes in front of it
    # (a self-extracting stub, or junk) do not stop another reader from opening it.
    data = b"\x00" * 300 + _docx(body=_paragraphs(f"Write to {EMAIL}"))
    part = _redact(_openai(data, filename="x.bin", media_type="application/octet-stream"))["messages"][0]["content"][1]
    assert part["type"] == "text" and EMAIL not in part["text"]


def test_a_word_file_whose_body_is_not_at_word_document_xml_is_read(scan):
    # Word finds the main part through the package's content types, at any path.
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr(
            "[Content_Types].xml",
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/main.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        )
        archive.writestr("word/main.xml", f"<w:document {_W}><w:body>{_paragraphs(EMAIL)}</w:body></w:document>")
    part = _redact(_openai(out.getvalue(), filename="x.docx"))["messages"][0]["content"][1]
    assert part["type"] == "text" and EMAIL not in part["text"]


def test_a_word_file_with_two_members_of_one_name_is_unreadable(scan):
    out = io.BytesIO()
    with pytest.warns(UserWarning), zipfile.ZipFile(out, "w") as archive:
        archive.writestr("word/document.xml", f"<w:document {_W}><w:body>{_paragraphs(EMAIL)}</w:body></w:document>")
        archive.writestr("word/document.xml", f"<w:document {_W}><w:body>{_paragraphs('Agenda')}</w:body></w:document>")
    with pytest.raises(DocumentRefused) as caught:
        _redact(_openai(out.getvalue(), filename="x.docx"))
    assert caught.value.reason == "malformed" and caught.value.kind == "docx"


def test_a_part_that_says_it_is_a_word_file_is_refused_when_it_is_not_one(scan):
    for data in (b"not a zip at all", _docx_less_zip()):
        with pytest.raises(DocumentRefused) as caught:
            _redact(_openai(data, filename="letter.docx", media_type="application/octet-stream"))
        assert caught.value.reason == "malformed" and caught.value.kind == "docx"


def _docx_less_zip() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("notes.txt", "nothing")
    return out.getvalue()


def test_a_word_file_with_a_dtd_is_unreadable(scan):
    data = _docx(
        raw_document=(
            f'<?xml version="1.0"?><!DOCTYPE d [<!ENTITY a "{EMAIL}">]><w:document {_W}><w:body>'
            "<w:p><w:r><w:t>&a;</w:t></w:r></w:p></w:body></w:document>"
        ).encode()
    )
    with pytest.raises(DocumentRefused) as caught:
        _redact(_openai(data, filename="x.docx"))
    assert caught.value.reason == "malformed" and caught.value.kind == "docx"


def test_a_word_file_with_embedded_files_is_unreadable(scan):
    data = _docx(body=_paragraphs("See the sheet"), extra={"word/embeddings/sheet1.xlsx": b"PK\x03\x04data"})
    with pytest.raises(DocumentRefused) as caught:
        _redact(_openai(data, filename="x.docx"))
    assert caught.value.reason == "embedded_files"


def test_a_word_part_larger_than_its_directory_says_is_not_read_past_the_limit(scan, monkeypatch):
    monkeypatch.setattr(document_scan, "_WORD_MAX_EXPANDED_BYTES", 10_000)
    data = _docx(body=_paragraphs("x" * 50_000))
    with pytest.raises(DocumentRefused) as caught:
        _redact(_openai(data, filename="x.docx"))
    assert caught.value.reason == "too_large"


# --- Block ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["block", "Block"])  # an unknown word refuses too
def test_block_refuses_a_document_with_personal_data_and_names_types_not_values(scan, mode):
    scan.setattr(settings, "DOCUMENT_SCAN", mode)
    with pytest.raises(DocumentRefused) as caught:
        _redact(_anthropic(_pdf([[f"Contact {EMAIL}", f"SSN {SSN}"]])))
    error = caught.value
    assert error.outcome == "pii" and error.kind == "pdf"
    assert "EMAIL" in ",".join(error.entity_types)
    message = error.client_message()
    assert EMAIL not in message and SSN not in message
    assert "messages[0].content[0]" in message


def test_block_sends_a_clean_document_as_it_is(scan):
    scan.setattr(settings, "DOCUMENT_SCAN", "block")
    payload = _anthropic(_pdf([["Nothing to see"]]))
    assert _redact(copy.deepcopy(payload)) == payload


# --- Documents that cannot be read --------------------------------------------------------------


@pytest.mark.parametrize(
    "make, reason",
    [
        (lambda: _encrypted_pdf(_pdf([[EMAIL]]), "s3cret"), "encrypted"),
        (lambda: _pdf([["Scanned letter follows"]], picture_page=True), "picture_pages"),
        (lambda: _pdf([], picture_page=True), "picture_pages"),
        (lambda: b"%PDF-1.4\n" + b"\x00garbage" * 50, "malformed"),
        (lambda: _pdf([["\x01\x02\x03\x04\x05\x06\x07 abc"]]), "unmapped_text"),
        (lambda: _pdf([["See the attachment"]], catalog_extra="/Names << /EmbeddedFiles << /Names [] >> >> "), "embedded_files"),
    ],
)
def test_an_unreadable_pdf_is_refused(scan, make, reason):
    with pytest.raises(DocumentRefused) as caught:
        _redact(_anthropic(make()))
    assert caught.value.reason == reason and caught.value.outcome == "unreadable"
    assert EMAIL not in str(caught.value)


def test_a_pdf_encrypted_with_an_empty_password_is_read(scan):
    out = _redact(_anthropic(_encrypted_pdf(_pdf([[f"Contact {EMAIL}"]]), "")))
    text = out["messages"][0]["content"][0]["source"]["data"]
    assert "Contact" in text and EMAIL not in text


def test_page_size_and_time_limits(scan):
    scan.setattr(settings, "DOCUMENT_SCAN_MAX_PAGES", 2)
    with pytest.raises(DocumentRefused) as caught:
        _redact(_anthropic(_pdf([["a"], ["b"], ["c"]])))
    assert caught.value.reason == "too_many_pages"
    scan.setattr(settings, "DOCUMENT_SCAN_MAX_PAGES", 500)
    scan.setattr(settings, "DOCUMENT_SCAN_MAX_BYTES", 100)
    with pytest.raises(DocumentRefused) as caught:
        _redact(_anthropic(_pdf([["a"]])))
    assert caught.value.reason == "too_large"
    scan.setattr(settings, "DOCUMENT_SCAN_MAX_BYTES", 10 * 1024 * 1024)
    with patch.object(document_scan.time, "monotonic", side_effect=[0.0] + [1000.0] * 20):
        with pytest.raises(DocumentRefused) as caught:
            _redact(_anthropic(_pdf([["a"], ["b"]])))
    assert caught.value.reason == "too_slow"


def test_a_mistyped_unreadable_value_from_a_role_refuses(scan):
    token = request_policy_ctx.set({"DOCUMENT_SCAN_UNREADABLE": "block"})
    try:
        with pytest.raises(DocumentRefused) as caught:
            _redact(_anthropic(_encrypted_pdf(_pdf([[EMAIL]]), "s3cret")))
    finally:
        request_policy_ctx.reset(token)
    assert caught.value.reason == "encrypted"


def test_forward_sends_an_unreadable_document_as_it_is_and_warns(scan, caplog):
    scan.setattr(settings, "DOCUMENT_SCAN_UNREADABLE", "forward")
    payload = _anthropic(_encrypted_pdf(_pdf([[EMAIL]]), "s3cret"))
    with caplog.at_level("WARNING"):
        assert _redact(copy.deepcopy(payload)) == payload
    assert "forwarded unread" in caplog.text and EMAIL not in caplog.text


# --- The request paths answer the client ----------------------------------------------------------


def _scan_post(payload: dict):
    return _scan_post_object(payload, Vault(), None, "vk-docs", "req-1", None, MaskingMode.STRUCTURAL_TAG, "anthropic")


def test_the_http_path_answers_400_and_writes_an_audit_record(scan):
    scan.setattr(settings, "DOCUMENT_SCAN", "block")
    events: list = []
    with patch.object(AuditLogger, "_enqueue_log", side_effect=lambda _severity, entry: events.append(entry)):
        with pytest.raises(RequestRefused) as caught:
            _scan_post(_anthropic(_pdf([[f"Contact {EMAIL}"]])))
    assert caught.value.status_code == 400
    assert caught.value.content["error"]["type"] == "document_refused"
    records = [event for event in events if event.get("event") == "DOCUMENT_REFUSED"]
    assert records and records[0]["outcome"] == "pii" and records[0]["virtual_key_id"] == "vk-docs"
    assert EMAIL not in str(events)


def test_the_ext_proc_path_answers_400(scan):
    scan.setattr(settings, "DOCUMENT_SCAN_UNREADABLE", "refuse")
    body = json.dumps(_anthropic(_encrypted_pdf(_pdf([[EMAIL]]), "pw"))).encode()
    with pytest.raises(RequestRefused) as caught:
        _scan_ext_proc_body(body, Vault(), "vk-docs", "req-2")
    assert caught.value.status_code == 400
    assert "is encrypted" in caught.value.content["error"]["message"]


# --- Start-up -------------------------------------------------------------------------------------


def test_start_up_refuses_when_the_pdf_reader_is_missing(scan):
    with patch.dict(sys.modules, {"pypdf": None}):
        assert "pypdf" in document_scan.reader_problem()
    scan.setattr(settings, "DOCUMENT_SCAN", "off")
    with patch.dict(sys.modules, {"pypdf": None}):
        assert document_scan.reader_problem() == ""


def test_start_up_refuses_when_a_role_turns_documents_on_and_the_reader_is_missing(scan):
    scan.setattr(settings, "DOCUMENT_SCAN", "off")
    scan.setattr(settings, "_flattened_policies", {"vk-docs": {"DOCUMENT_SCAN": "block"}})
    with patch.dict(sys.modules, {"pypdf": None}):
        problem = document_scan.reader_problem()
    assert "pypdf" in problem and "role in policies.yaml" in problem


def test_a_key_that_turns_documents_on_without_the_reader_is_refused_not_forwarded(scan):
    # The global setting is off, so start-up let it through; the key's role turns it on later.
    scan.setattr(settings, "DOCUMENT_SCAN", "off")
    scan.setattr(settings, "DOCUMENT_SCAN_UNREADABLE", "forward")
    scan.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    token = request_policy_ctx.set({"DOCUMENT_SCAN": "block"})
    try:
        with patch.dict(sys.modules, {"pypdf": None}):
            with pytest.raises(RequestRefused) as caught:
                _scan_post(_anthropic(_pdf([[f"SSN {SSN}"]])))
    finally:
        request_policy_ctx.reset(token)
    assert caught.value.status_code == 400
    assert "pypdf is not installed" in caught.value.content["error"]["message"]


def test_an_unexpected_failure_while_reading_is_a_refusal(scan):
    scan.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_OPEN")
    with patch.object(document_scan, "_pdf_text", side_effect=RuntimeError("boom")):
        with pytest.raises(RequestRefused) as caught:
            _scan_post(_anthropic(_pdf([[f"SSN {SSN}"]])))
    assert caught.value.status_code == 400
    assert "could not be read" in caught.value.content["error"]["message"]


def test_the_start_up_summary_says_what_happens_to_documents(scan):
    from llm_shield_proxy.core.startup_checks import startup_summary

    assert "PDF and Word documents: read; with personal data replaced by their redacted text" in startup_summary(
        settings, pii_engine
    )
    scan.setattr(settings, "DOCUMENT_SCAN", "off")
    assert "PDF and Word documents: sent as they are (DOCUMENT_SCAN=off)" in startup_summary(settings, pii_engine)


# --- End to end, through the HTTP listener -------------------------------------------------------

OPENAI = "https://api.openai.com"


@pytest.fixture
def proxy(monkeypatch, scan, request):
    key = f"vk-docs-{request.node.name}"[:60]
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", OPENAI)
    monkeypatch.setattr(settings, "UPSTREAM_API_KEY", "sk-proxy-global-key")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", None)
    monkeypatch.setattr(settings, "SHIELD_FAILURE_MODE", "FAIL_CLOSED")
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", False)
    monkeypatch.setattr(settings, "ENABLE_RETRY_FAILOVER", False)
    monkeypatch.setattr(settings, "ENABLE_BLAST_RADIUS_LIMITS", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)
    monkeypatch.setattr(settings, "ENABLE_WATERMARKING", False)
    monkeypatch.setattr(settings, "ENABLE_AGENT_BREAKER", False)
    from fastapi.testclient import TestClient

    from llm_shield_proxy.api.main import app

    return TestClient(app), {"Authorization": f"Bearer {key}"}


def test_the_provider_gets_redacted_text_and_the_reply_gets_the_values_back(proxy, httpx_mock):
    client, headers = proxy
    seen: list = []

    def provider(request):
        body = json.loads(request.content)
        seen.append(body)
        echoed = body["messages"][0]["content"][1]["text"]
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "model": "gpt-4o",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": echoed}, "finish_reason": "stop"}],
            },
        )

    httpx_mock.add_callback(provider, method="POST", url=f"{OPENAI}/v1/chat/completions")
    response = client.post("/v1/chat/completions", headers=headers, json=_openai(_pdf([[f"Write to {EMAIL}"]])))
    assert response.status_code == 200, response.text
    sent = json.dumps(seen[0])
    assert EMAIL not in sent and "application/pdf" not in sent
    assert EMAIL in response.json()["choices"][0]["message"]["content"]


def test_a_refused_document_is_never_sent(proxy, httpx_mock, scan):
    client, headers = proxy
    scan.setattr(settings, "DOCUMENT_SCAN", "block")
    response = client.post("/v1/chat/completions", headers=headers, json=_openai(_pdf([[f"Write to {EMAIL}"]])))
    assert response.status_code == 400
    assert response.json()["error"]["type"] == "document_refused"
    assert EMAIL not in response.text
    assert httpx_mock.get_requests() == []


# --- Bedrock Converse document blocks, through the Bedrock route -------------------------------

BEDROCK = "https://bedrock-runtime.us-west-2.amazonaws.com"
CONVERSE_PATH = "/model/anthropic.claude-3-5-sonnet-20241022-v2:0/converse"


def _converse(data: bytes, extension: str = "pdf", **document) -> dict:
    block = {"document": {"name": "Report", "format": extension, "source": {"bytes": _b64(data)}, **document}}
    return {"messages": [{"role": "user", "content": [{"text": "Summarise the attached document."}, block]}]}


def _large_pdf() -> bytes:
    """A PDF the size of a real one: a stream of incompressible bytes and a long cross-reference table."""
    import random

    noise = random.Random(7).randbytes(60_000)
    rows = b"".join(b"%010d 00000 n \n" % (index * 397) for index in range(1, 200))
    return b"%PDF-1.7\n1 0 obj\nstream\n" + noise + b"\nendstream\nxref\n0 200\n" + rows + b"startxref\n60100\n%%EOF\n"


@pytest.fixture
def bedrock(proxy, httpx_mock, monkeypatch):
    client, headers = proxy
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", BEDROCK)
    monkeypatch.setattr(settings, "BEDROCK_AUTH", "api_key")

    def post(body: dict):
        """(the client's response, the body the stub provider received or None)"""
        response = client.post(CONVERSE_PATH, headers=headers, json=body)
        requests = httpx_mock.get_requests()
        return response, json.loads(requests[-1].content) if requests else None

    def reply(request):
        text = json.loads(request.content)["messages"][0]["content"][-1].get("text", "ok")
        return httpx.Response(
            200, json={"output": {"message": {"role": "assistant", "content": [{"text": text}]}}, "stopReason": "end_turn"}
        )

    httpx_mock.add_callback(reply, method="POST", is_optional=True, is_reusable=True)
    return post


def test_a_converse_document_is_replaced_by_its_redacted_text(bedrock):
    body = _converse(_pdf([["Invoice 2026-114", f"Contact {EMAIL}"]]), context=f"Sent by {SSN}")
    response, sent = bedrock(body)

    assert response.status_code == 200, response.text
    question, block = sent["messages"][0]["content"]
    assert question == body["messages"][0]["content"][0]
    assert set(block) == {"text"}
    assert block["text"].startswith("Sent by ")  # the document's context
    assert "File: Report.pdf" in block["text"] and "Invoice 2026-114" in block["text"]
    assert EMAIL not in block["text"] and SSN not in block["text"]
    assert EMAIL in response.json()["output"]["message"]["content"][0]["text"]


def test_a_converse_word_document_is_read(bedrock):
    _response, sent = bedrock(_converse(_docx(_paragraphs(f"Contact {EMAIL}")), "docx"))
    assert set(sent["messages"][0]["content"][1]) == {"text"}
    assert EMAIL not in json.dumps(sent)


def test_block_refuses_a_converse_document_with_personal_data(bedrock, scan):
    scan.setattr(settings, "DOCUMENT_SCAN", "block")
    response, sent = bedrock(_converse(_pdf([[f"Contact {EMAIL}"]])))

    assert response.status_code == 400
    assert response.json()["error"]["type"] == "document_refused"
    assert EMAIL not in response.text and sent is None


@pytest.mark.parametrize("mode", ["redact", "block"])
def test_an_unreadable_converse_document_follows_the_unreadable_setting(bedrock, scan, mode):
    scan.setattr(settings, "DOCUMENT_SCAN", mode)
    body = _converse(_encrypted_pdf(_pdf([[EMAIL]]), "secret"))
    response, sent = bedrock(body)
    assert response.status_code == 400 and sent is None

    scan.setattr(settings, "DOCUMENT_SCAN_UNREADABLE", "forward")
    response, sent = bedrock(body)
    assert response.status_code == 200 and sent == body


def test_with_the_setting_off_a_converse_document_goes_out_as_sent(bedrock, scan):
    scan.setattr(settings, "DOCUMENT_SCAN", "off")
    body = _converse(_pdf([[f"Contact {EMAIL}"]]))
    response, sent = bedrock(body)
    assert response.status_code == 200 and sent == body


@pytest.mark.parametrize("mode", ["off", "redact", "block"])
def test_a_clean_converse_document_and_a_picture_go_out_byte_for_byte(bedrock, scan, mode):
    scan.setattr(settings, "DOCUMENT_SCAN", mode)
    body = _converse(_pdf([["Quarterly plan", "Ship the new onboarding flow"]]))
    picture = _b64(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 90)
    body["messages"][0]["content"].append({"image": {"format": "png", "source": {"bytes": picture}}})
    response, sent = bedrock(body)
    assert response.status_code == 200 and sent == body


def test_a_large_converse_document_goes_out_as_sent_or_is_refused_by_the_blob_policy(bedrock, scan):
    scan.setattr(settings, "DOCUMENT_SCAN", "off")
    scan.setattr(settings, "UNMAPPED_BLOB_POLICY", "warn")
    body = _converse(_large_pdf())
    response, sent = bedrock(body)
    assert response.status_code == 200 and sent == body

    scan.setattr(settings, "UNMAPPED_BLOB_POLICY", "block")
    assert bedrock(body)[0].status_code == 413


@pytest.mark.parametrize("filler", [0, 3000])
def test_a_converse_text_file_is_scanned_as_text(bedrock, filler):
    text = "word " * filler + f"Contact {EMAIL} today. " + "word " * filler
    response, sent = bedrock(_converse(text.encode(), "txt"))

    document = sent["messages"][0]["content"][1]["document"]
    received = base64.b64decode(document["source"]["bytes"], validate=True).decode()
    assert response.status_code == 200 and document["format"] == "txt"
    assert received.startswith("word " * filler) and "today." in received and EMAIL not in received


def test_a_converse_document_in_a_tool_result_is_read(bedrock, scan):
    scan.setattr(settings, "DOCUMENT_SCAN", "block")
    body = _converse(_pdf([[f"Contact {EMAIL}"]]))
    body["messages"][0]["content"] = [{"toolResult": {"toolUseId": "t1", "content": body["messages"][0]["content"]}}]
    assert bedrock(body)[0].status_code == 400


@pytest.mark.parametrize("mode", ["redact", "block"])
def test_an_object_that_fits_two_document_shapes_has_each_document_read(scan, mode):
    scan.setattr(settings, "DOCUMENT_SCAN", mode)
    clean, personal = _pdf([["Quarterly plan"]]), _pdf([[f"Contact {EMAIL}"]])
    payload = _anthropic(clean, **_converse(personal)["messages"][0]["content"][1])
    if mode == "block":
        with pytest.raises(DocumentRefused):
            _redact(payload)
        return
    block = _redact(payload)["messages"][0]["content"][0]
    assert "document" not in block and EMAIL not in block["text"]
