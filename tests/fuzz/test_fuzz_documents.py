"""Fuzzing the PDF and Word reader (DOCUMENT_SCAN) with damaged and disguised files.

A document the proxy cannot read must never go to the provider unread when another reader
can open it. The oracle here is a lenient reader: pypdf with strict=False for PDFs, and
Python's zipfile (which finds a zip by the directory at its end, whatever comes first) for
Word files. For every mutation of a document that holds an email address, the request is
either refused, or the document is replaced by its text, or the lenient reader cannot find
the address in the bytes that go out.

Found by these tests and fixed in the same change:

* A PDF whose header was damaged by one byte (`$PDF-1.4`), late (after 1024 bytes of junk)
  or missing went out unread; pypdf reads all three.
* A Word file with bytes before its zip went out unread; zipfile reads it.
* A Word file with two `word/document.xml` members was read by its last one; a reader that
  takes the first sees other text.
"""

from __future__ import annotations

import base64
import copy
import io
import logging
import time
import warnings
import zipfile
from typing import List, Optional, Tuple

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

pytest.importorskip("pypdf")

from llm_shield_proxy.core.config import settings  # noqa: E402
from llm_shield_proxy.engines import document_scan  # noqa: E402
from llm_shield_proxy.engines.document_scan import DocumentRefused  # noqa: E402
from llm_shield_proxy.engines.pii_engine import pii_engine  # noqa: E402
from tests.test_documents_are_read import EMAIL, _docx, _paragraphs, _pdf  # noqa: E402

SEEDS = (
    _pdf([[f"Contact {EMAIL}"]]),
    _pdf([["Quarterly notes"], [f"Write to {EMAIL} today"]], info={"Title": "Notes"}),
    _docx(body=_paragraphs("Contact " + EMAIL)),
    _docx(body=_paragraphs("Agenda"), header=_paragraphs(EMAIL)),
)
MEDIA_TYPES = (
    "application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/octet-stream",
)
# How long one document may take, well above DOCUMENT_SCAN_TIMEOUT_SECONDS below: the reader
# checks its deadline between pages and parts, so a stuck parser shows up here.
_SECONDS = 8.0

Mutation = Tuple[str, int, int]
_mutation = st.tuples(
    st.sampled_from(["flip", "delete", "insert", "truncate", "repeat", "prefix", "suffix"]),
    st.integers(0, 10**6),
    st.integers(0, 255),
)


@pytest.fixture
def scan(monkeypatch):
    monkeypatch.setattr(settings, "DOCUMENT_SCAN", "redact")
    monkeypatch.setattr(settings, "DOCUMENT_SCAN_UNREADABLE", "refuse")
    monkeypatch.setattr(settings, "DOCUMENT_SCAN_MAX_BYTES", 10 * 1024 * 1024)
    monkeypatch.setattr(settings, "DOCUMENT_SCAN_MAX_PAGES", 500)
    monkeypatch.setattr(settings, "DOCUMENT_SCAN_TIMEOUT_SECONDS", 3.0)
    return monkeypatch


def mutate(data: bytes, mutations: List[Mutation]) -> bytes:
    out = bytearray(data)
    for kind, position, value in mutations:
        if not out:
            break
        index = position % len(out)
        if kind == "flip":
            out[index] ^= (value % 255) + 1
        elif kind == "delete":
            del out[index : index + (value % 16) + 1]
        elif kind == "insert":
            out[index:index] = bytes([value]) * ((value % 7) + 1)
        elif kind == "truncate":
            del out[index:]
        elif kind == "repeat":
            out[index:index] = out[index : index + (value % 64) + 1]
        elif kind == "prefix":
            out[0:0] = bytes([value]) * (position % 3000)
        elif kind == "suffix":
            out.extend(bytes([value]) * (position % 3000))
    return bytes(out)


def lenient_reader_finds(data: bytes, value: str) -> Optional[str]:
    """Which lenient reader finds `value` in the file, if any."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        logging.getLogger("pypdf").setLevel(logging.CRITICAL + 1)
        try:
            from pypdf import PdfReader

            reader = PdfReader(io.BytesIO(data), strict=False)
            for page in reader.pages:
                if value in (page.extract_text() or ""):
                    return "pdf"
        except Exception:  # noqa: BLE001 - an oracle that cannot read finds nothing
            pass
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        if not any(info.filename.startswith("word/") for info in archive.infolist()):
            return None  # a zip with no Word parts is another format, which is not read
        for info in archive.infolist():
            try:
                if value.encode() in archive.read(info):
                    return "zip"
            except Exception:  # noqa: BLE001
                continue
    except Exception:  # noqa: BLE001
        pass
    return None


def _payload(data: bytes, media_type: str, filename: str = "attachment") -> dict:
    encoded = base64.b64encode(data).decode("ascii")
    return {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Summarise this."},
                    {"type": "file", "file": {"filename": filename, "file_data": f"data:{media_type};base64,{encoded}"}},
                ],
            }
        ],
    }


def _check(data: bytes, media_type: str) -> None:
    payload = _payload(data, media_type)
    before = copy.deepcopy(payload)
    started = time.monotonic()
    try:
        out = document_scan.prepare(payload, pii_engine, None)
    except DocumentRefused as refused:
        # A refusal names a path and a reason, never the text.
        assert EMAIL not in str(refused)
        return
    finally:
        assert time.monotonic() - started < _SECONDS
    assert payload == before, "the request was changed in place"
    part = out["messages"][0]["content"][1]
    if part.get("type") == "text":
        # Replaced by its text, which the request walk then redacts.
        assert EMAIL in part["text"] or not lenient_reader_finds(data, EMAIL)
        return
    # Forwarded as sent: no reader may find the address in it.
    assert lenient_reader_finds(data, EMAIL) is None


@given(st.sampled_from(range(len(SEEDS))), st.lists(_mutation, max_size=6), st.sampled_from(MEDIA_TYPES))
@example(0, [("flip", 0, 0)], "application/pdf")  # $PDF-1.4
@example(0, [("flip", 0, 0)], "application/octet-stream")
@example(0, [("prefix", 1500, 0)], "application/octet-stream")  # header after byte 1024
@example(2, [("prefix", 139, 139)], "application/octet-stream")  # bytes before the zip
@example(3, [("flip", 0, 0)], MEDIA_TYPES[1])
def test_a_damaged_document_is_refused_or_read_never_forwarded_unread(scan, seed, mutations, media_type):
    _check(mutate(SEEDS[seed], mutations), media_type)


@given(st.binary(max_size=4096), st.sampled_from(MEDIA_TYPES))
def test_arbitrary_bytes_never_break_the_reader(scan, data, media_type):
    payload = _payload(data, media_type)
    try:
        document_scan.prepare(payload, pii_engine, None)
    except DocumentRefused:
        pass


@given(st.sampled_from([0, 1]), st.sampled_from([2, 3]), st.booleans(), st.sampled_from(MEDIA_TYPES))
def test_a_file_that_is_both_a_pdf_and_a_zip_is_read_as_both(scan, pdf_seed, zip_seed, pdf_first, media_type):
    pdf, word = SEEDS[pdf_seed], SEEDS[zip_seed]
    _check(pdf + word if pdf_first else word + pdf, media_type)


def _word_with(members: List[Tuple[str, bytes]]) -> bytes:
    out = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns about the duplicate name
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in members:
                archive.writestr(name, data)
    return out.getvalue()


_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def _body(text: str) -> bytes:
    return f"<w:document {_W}><w:body>{_paragraphs(text)}</w:body></w:document>".encode()


@given(st.permutations([("word/document.xml", _body("Agenda")), ("word/document.xml", _body("Contact " + EMAIL))]))
def test_two_members_with_one_name_are_unreadable(scan, members):
    with pytest.raises(DocumentRefused) as refused:
        document_scan.prepare(_payload(_word_with(members), MEDIA_TYPES[1]), pii_engine, None)
    assert refused.value.reason == "malformed"


@given(st.from_regex(r"word/[a-z]{1,10}\.xml", fullmatch=True).filter(lambda name: name != "word/document.xml"))
def test_the_main_part_is_read_wherever_the_package_puts_it(scan, main_part):
    content_types = (
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        f'<Override PartName="/{main_part}" ContentType="application/vnd.openxmlformats-officedocument.'
        'wordprocessingml.document.main+xml"/></Types>'
    ).encode()
    data = _word_with([("[Content_Types].xml", content_types), (main_part, _body("Contact " + EMAIL))])
    out = document_scan.prepare(_payload(data, "application/octet-stream"), pii_engine, None)
    part = out["messages"][0]["content"][1]
    assert part["type"] == "text" and EMAIL in part["text"]
