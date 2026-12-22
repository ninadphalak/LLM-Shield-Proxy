"""PDF and Word documents in a request, read as text and scanned like message text (DOCUMENT_SCAN).

Off by default. Until 1.13 a document a client sent inline (an Anthropic `document` block
with a base64 source, an OpenAI `file` part, a Responses `input_file`, a Gemini
`inlineData` part, a Bedrock Converse `document` block) went to the provider as sent: its bytes are binary, and no detector can
read text inside a compressed PDF stream or a zipped Word file.

With DOCUMENT_SCAN on, before the request walk runs:

1. Each such document is recognised by its bytes (a PDF header, or a zip holding
   `word/document.xml`), not by the media type the client declared.
2. Its text is read: every page's text, annotations, form field values and metadata of a
   PDF; the body, headers, footers, footnotes, endnotes, comments, tracked deletions,
   field codes, link targets and properties of a Word file.
3. The detectors read that text, as they read request text.
   - Nothing found: the document goes out byte for byte, as before.
   - Something found, DOCUMENT_SCAN=redact: the document is replaced by its text, in the
     same request shape (see _REPLACEMENTS), and the request walk then redacts that text
     like any other message text: same stand-ins, same vault, same restore in the reply.
     The layout, pictures and fonts of that one document do not reach the provider.
   - Something found, DOCUMENT_SCAN=block: the request is refused (DocumentRefused).
4. A document whose text cannot be read in full (encrypted, over the size, page or time
   limit, a page that is only a picture, embedded files, a file that does not parse) is
   refused, or under DOCUMENT_SCAN_UNREADABLE=forward sent as it is with a warning.

A PDF or Word file cannot be rewritten with its values replaced and stay the same file: a
value can be split across text runs, drawn glyph by glyph, or repeated in metadata. So a
document with personal data in it is either sent as redacted text, or not sent.

Text in pictures is not read (there is no OCR): a page with no text that holds a picture
makes the document unreadable, but a picture on a page that also has text is not looked
at. Other formats (spreadsheets, slides, legacy .doc) are left to the rules that applied
before.
"""

from __future__ import annotations

import base64
import binascii
import io
import logging
import re
import time
import zipfile
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from xml.parsers import expat

from llm_shield_proxy.core.config import settings

logger = logging.getLogger(__name__)

# How deep the search for documents goes. The request walk refuses deeper payloads itself.
_MAX_DEPTH = 64

# A PDF's header may sit anywhere in its first 1024 bytes.
_PDF_HEADER_WINDOW = 1024
# Bytes that only a PDF carries: its header (or the rest of it, when its first byte is
# damaged), its cross-reference marker and its catalog key.
_PDF_MARKERS = (b"%PDF", b"PDF-1.", b"PDF-2.", b"startxref", b"/Root")
# PNG, JPEG, GIF and WebP (RIFF) files.
_PICTURE_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF")
# A zip's end-of-directory record sits in its last 22 bytes plus a comment of up to 64 KiB.
_ZIP_DIRECTORY_WINDOW = 22 + 65535
_WORD_EXTENSIONS = (".docx", ".docm", ".dotx", ".dotm")
# A package whose content types or relationships name a Word main part.
_WORD_PACKAGE_MARKERS = (b"wordprocessingml.document.main", b"wordprocessingml.template.main")

# Word parts that hold text a reader of the file sees or the file carries.
_WORD_TEXT_PART = re.compile(
    r"word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments(?:Extended|Ids|Extensible)?)\.xml"
    r"|word/glossary/document\.xml"
)
_WORD_PROPERTY_PARTS = ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml")
# Parts whose text is in elements of their own (chart labels and values, SmartArt, data bound
# to content controls): all of their text is read.
_WORD_OTHER_TEXT_PART = re.compile(r"word/(?:charts|diagrams)/[^/]+\.xml|customXml/item\d+\.xml")
_WORD_RELATIONSHIP_PART = re.compile(r"word/_rels/[^/]+\.rels")
# Elements whose text is the document's text: runs, deleted runs (tracked changes keep them
# in the file) and field codes (a mailto: link is one).
_WORD_TEXT_TAGS = frozenset({"t", "delText", "instrText"})
_WORD_TAB_TAGS = frozenset({"tab", "ptab"})
_WORD_BREAK_TAGS = frozenset({"br", "cr"})
# Most bytes read out of a Word file's parts, whatever its zip directory claims.
_WORD_MAX_EXPANDED_BYTES = 64 * 1024 * 1024

# Metadata a PDF carries about its author and content.
_PDF_INFO_KEYS = ("/Title", "/Author", "/Subject", "/Keywords", "/Creator")

_DATA_URI = re.compile(r"data:([^,;]{0,128})((?:;[^,;]{1,128}){0,8});base64,", re.IGNORECASE)

# Plain-words reasons a document could not be read, for refusals and warnings.
REASONS: Dict[str, str] = {
    "encrypted": "is encrypted",
    "too_large": "is larger than DOCUMENT_SCAN_MAX_BYTES",
    "too_many_pages": "has more pages than DOCUMENT_SCAN_MAX_PAGES",
    "too_slow": "took longer than DOCUMENT_SCAN_TIMEOUT_SECONDS to read",
    "picture_pages": "has a page that is only a picture (a scan), and text in pictures is not read",
    "no_text": "has no text to read (a scan or pictures only), and text in pictures is not read",
    "embedded_files": "holds embedded files, which are not read",
    "malformed": "could not be read",
    "unmapped_text": "has text whose characters cannot be told (a font with no character map)",
    "no_reader": "could not be read because this proxy has no PDF reader (pypdf is not installed)",
}

# Reasons that are the proxy's own set-up, not the document's: refused under either
# DOCUMENT_SCAN_UNREADABLE value, because forwarding would send every PDF unread.
_ALWAYS_REFUSED = frozenset({"no_reader"})


class DocumentRefused(ValueError):
    """A document the request carries is refused: personal data under DOCUMENT_SCAN=block,
    or unreadable under DOCUMENT_SCAN_UNREADABLE=refuse.

    Carries no document text: the JSON path (keys with personal data written as `[key]`),
    the format, and either the entity types found or the reason it could not be read.
    """

    def __init__(self, json_path: str, kind: str, entity_types: Tuple[str, ...] = (), reason: str = "") -> None:
        from llm_shield_proxy.engines.pii_engine import safe_json_path

        self.json_path = safe_json_path(json_path) if json_path else "<root>"
        self.kind = kind
        self.entity_types = entity_types
        self.reason = reason
        super().__init__(self.client_message())

    @property
    def outcome(self) -> str:
        return "unreadable" if self.reason else "pii"

    def client_message(self) -> str:
        label = _KIND_LABELS.get(self.kind, "document")
        if self.reason:
            return (
                f"The {label} at '{self.json_path}' {REASONS.get(self.reason, REASONS['malformed'])}, so the "
                "proxy cannot check it for personal data and does not send it. Send its text in the "
                "request instead."
            )
        return (
            f"The {label} at '{self.json_path}' contains personal data ({', '.join(self.entity_types)}), "
            "and this proxy refuses documents with personal data (DOCUMENT_SCAN=block). Send the "
            "document's text in the request instead, so its values can be replaced."
        )


_KIND_LABELS = {"pdf": "PDF document", "docx": "Word document"}


class _Unreadable(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class _Found:
    """A document in the payload: where its encoded bytes are and how to replace it."""

    encoded: str
    filename: str
    replace: Callable[[Dict[str, Any], str], Dict[str, Any]]
    # The media type the part names for itself (source.media_type, mimeType), if any.
    media_type: str = ""


# --- Where documents are, and what replaces one -------------------------------------------


def _anthropic_text_source(node: Dict[str, Any], text: str) -> Dict[str, Any]:
    # A document block keeps its title, context, citations and cache_control; only its
    # source becomes Anthropic's plain-text source.
    replaced = dict(node)
    replaced["source"] = {"type": "text", "media_type": "text/plain", "data": text}
    return replaced


def _with_file_name(filename: str, text: str) -> str:
    """An OpenAI or Responses file part names its file; the text part that replaces it says
    which file the text came from (the name is scanned with the text)."""
    return f"File: {filename}\n\n{text}" if filename else text


def _openai_text_part(node: Dict[str, Any], text: str) -> Dict[str, Any]:
    return {"type": "text", "text": text}


def _responses_text_part(node: Dict[str, Any], text: str) -> Dict[str, Any]:
    return {"type": "input_text", "text": text}


def _gemini_text_part(key: str) -> Callable[[Dict[str, Any], str], Dict[str, Any]]:
    def replace(node: Dict[str, Any], text: str) -> Dict[str, Any]:
        replaced = {name: value for name, value in node.items() if name != key}
        replaced["text"] = text
        return replaced

    return replace


def _converse_text_block(node: Dict[str, Any], text: str) -> Dict[str, Any]:
    # A text block, which every Converse model takes. The document's own `context` stays in it.
    document = node.get("document")
    context = document.get("context") if isinstance(document, dict) else None
    replaced = {name: value for name, value in node.items() if name != "document"}
    replaced["text"] = f"{context}\n\n{text}" if isinstance(context, str) and context else text
    return replaced


def _documents_at(node: Dict[str, Any]) -> List[_Found]:
    """The inline documents this object is, by request shape. A part has one; an object that
    fits more than one shape has each of them read."""
    documents: List[_Found] = []
    kind = node.get("type")
    if kind == "document":
        source = node.get("source")
        if isinstance(source, dict) and source.get("type") == "base64" and isinstance(source.get("data"), str):
            documents.append(_Found(source["data"], "", _anthropic_text_source, str(source.get("media_type") or "")))
    if kind == "file":
        file = node.get("file")
        if isinstance(file, dict) and isinstance(file.get("file_data"), str):
            documents.append(_Found(file["file_data"], str(file.get("filename") or ""), _openai_text_part))
    if kind == "input_file" and isinstance(node.get("file_data"), str):
        documents.append(_Found(node["file_data"], str(node.get("filename") or ""), _responses_text_part))
    for key in ("inlineData", "inline_data"):
        inline = node.get(key)
        if isinstance(inline, dict) and isinstance(inline.get("data"), str):
            media_type = inline.get("mimeType", inline.get("mime_type"))
            documents.append(_Found(inline["data"], "", _gemini_text_part(key), str(media_type or "")))
    # Bedrock Converse: {"document": {"name", "format", "source": {"bytes"}}}, with no `type`.
    document = node.get("document")
    source = document.get("source") if isinstance(document, dict) else None
    if isinstance(document, dict) and isinstance(source, dict) and isinstance(source.get("bytes"), str):
        name = str(document.get("name") or "document")
        extension = document.get("format")
        filename = f"{name}.{extension}" if isinstance(extension, str) and extension else name
        documents.append(_Found(source["bytes"], filename, _converse_text_block))
    return documents


# --- Reading the bytes ------------------------------------------------------------------


def _payload_of(encoded: str) -> Tuple[str, str]:
    """(declared media type, base64 payload) of a data: URI or bare base64."""
    match = _DATA_URI.match(encoded)
    if match:
        return match.group(1).lower(), encoded[match.end() :]
    return "", encoded


def _decode(payload: str, limit: Optional[int] = None) -> Optional[bytes]:
    """The bytes of standard or URL-safe base64; None when it is not base64.

    With `limit`, only enough of the payload for that many bytes is decoded.
    """
    compact = "".join(payload.split())
    if limit is not None:
        compact = compact[: (limit + 2) // 3 * 4]
    if not compact:
        return None
    altchars = b"-_" if ("-" in compact or "_" in compact) else None
    padded = compact + "=" * (-len(compact) % 4)
    try:
        return base64.b64decode(padded, altchars=altchars, validate=True)
    except (binascii.Error, ValueError):
        return None


def _declared(found: _Found, uri_media_type: str) -> str:
    """'pdf', 'docx' or '': what the part says it is, by its media type or its file name."""
    named = " ".join((found.media_type, uri_media_type)).lower()
    filename = found.filename.lower().rstrip()
    if "pdf" in named or filename.endswith(".pdf"):
        return "pdf"
    if "wordprocessingml" in named or filename.endswith(_WORD_EXTENSIONS):
        return "docx"
    return ""


def _looks_like_pdf(data: bytes) -> bool:
    """True when the bytes may be read as a PDF by some reader.

    Not only a header in the first 1024 bytes: lenient readers (pypdf among them) open a PDF
    whose header is late, damaged or missing, from its objects and trailer. A file with any
    of these markers is read as a PDF; one that then cannot be read is refused.
    """
    if b"%PDF-" in data[:_PDF_HEADER_WINDOW]:
        return True
    if data.startswith(_PICTURE_MAGIC):
        # A picture is not read as a PDF for a marker inside its compressed pixels; a
        # picture that declares itself a PDF is (see _kinds).
        return False
    return any(marker in data for marker in _PDF_MARKERS)


def _zip_names(data: bytes) -> Optional[List[str]]:
    """The member names of a zip archive anywhere in the bytes (a reader finds a zip by the
    directory at its end, not by its first bytes); None when there is none."""
    if b"PK\x05\x06" not in data[-(_ZIP_DIRECTORY_WINDOW):]:
        return None
    try:
        return zipfile.ZipFile(io.BytesIO(data)).namelist()
    except (zipfile.BadZipFile, ValueError, OSError, EOFError, NotImplementedError):
        return None


def _is_word_package(archive: zipfile.ZipFile, names: List[str], budget: List[int]) -> bool:
    """True when a zip is a Word document: it has parts under word/ (a damaged or renamed
    main part is still a Word file to a lenient reader), or its content types name a Word
    main part, which Word opens wherever in the package it is."""
    if any(name.startswith("word/") for name in names):
        return True
    name = "[Content_Types].xml"
    return name in names and any(marker in _read_zip_member(archive, name, budget) for marker in _WORD_PACKAGE_MARKERS)


def _kinds(data: bytes, declared: str) -> List[str]:
    """The formats the bytes are read as, in order: 'pdf', 'zip', or both (a file can be
    both, and which one a reader sees depends on the reader)."""
    kinds: List[str] = []
    is_zip = _zip_names(data) is not None
    # A part that says it is a PDF is read as one unless its bytes are a zip: a Word file
    # sent with a PDF media type is read as the Word file it is.
    if _looks_like_pdf(data) or (declared == "pdf" and not is_zip):
        kinds.append("pdf")
    if is_zip or declared == "docx":
        kinds.append("zip")
    return kinds


def _deadline_check(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise _Unreadable("too_slow")


def _pdf_text(data: bytes, max_pages: int, deadline: float) -> str:
    try:
        from pypdf import PdfReader
    except ImportError:
        # Start-up refuses this when DOCUMENT_SCAN is on globally or for a key's role, but a
        # role can turn it on later in a reloaded policies.yaml: refuse, never pass it on.
        raise _Unreadable("no_reader") from None

    # pypdf's own log lines can quote names and strings from the file. Its errors reach this
    # module as exceptions, which are logged by type only.
    logging.getLogger("pypdf").setLevel(logging.CRITICAL + 1)

    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            # Many PDFs are encrypted with an empty password only to set permissions; those
            # open for anyone, and are read. Any other password is the sender's to keep.
            try:
                opened = reader.decrypt("")
            except Exception:  # noqa: BLE001
                opened = 0
            if not opened:
                raise _Unreadable("encrypted")
        pages = reader.pages
        if len(pages) > max_pages:
            raise _Unreadable("too_many_pages")
        names = reader.trailer["/Root"].get("/Names")
        if names is not None and "/EmbeddedFiles" in names.get_object():
            raise _Unreadable("embedded_files")
        parts: List[str] = []
        info = reader.metadata
        if info:
            parts.extend(str(info.get(key)) for key in _PDF_INFO_KEYS if info.get(key))
        found_text = False
        for page in pages:
            _deadline_check(deadline)
            text = page.extract_text() or ""
            if text.strip():
                found_text = True
            elif _page_has_picture(page):
                raise _Unreadable("picture_pages")
            parts.append(text)
            parts.extend(_annotation_texts(page))
        _deadline_check(deadline)
        fields = reader.get_fields() or {}
        for field in fields.values():
            value = field.get("/V") if isinstance(field, dict) else None
            if value not in (None, ""):
                parts.append(str(value))
        if len(pages) and not found_text:
            raise _Unreadable("no_text")
        text = "\n\n".join(part for part in parts if part)
        if _unmapped_share(text) > _MAX_UNMAPPED_SHARE:
            raise _Unreadable("unmapped_text")
        return text
    except _Unreadable:
        raise
    except Exception as error:  # noqa: BLE001
        # Type name only: a parser error can quote the file.
        logger.warning("A PDF document could not be read (%s)", type(error).__name__)
        raise _Unreadable("malformed") from None


# Share of a PDF's visible characters that may be glyphs with no known character (control
# and private-use characters, the replacement character) before its text counts as unread:
# a font with no character map gives glyph numbers, not the letters on the page, and the
# detectors would find nothing in them.
_MAX_UNMAPPED_SHARE = 0.05


def _unmapped_share(text: str) -> float:
    import unicodedata

    visible = 0
    unmapped = 0
    for char in text:
        if char.isspace():
            continue
        visible += 1
        if char == "\ufffd" or unicodedata.category(char) in ("Cc", "Co", "Cn", "Cs"):
            unmapped += 1
    return unmapped / visible if visible else 0.0


def _page_has_picture(page: Any) -> bool:
    """True when the page draws an image (its resources name one), whether or not it is visible."""
    try:
        resources = page.get("/Resources")
        resources = resources.get_object() if resources is not None else None
        objects = resources.get("/XObject") if resources else None
        objects = objects.get_object() if objects is not None else None
        if not objects:
            return False
        for reference in objects.values():
            obj = reference.get_object()
            if obj.get("/Subtype") in ("/Image", "/Form"):
                return True
    except Exception:  # noqa: BLE001
        return True  # cannot tell: treat as a picture, so the page is not passed unread
    return False


def _annotation_texts(page: Any) -> List[str]:
    """The text of a page's comments and notes: their contents and author."""
    texts: List[str] = []
    annotations = page.get("/Annots")
    if annotations is None:
        return texts
    for reference in annotations.get_object() or []:
        annotation = reference.get_object()
        if annotation.get("/Subtype") == "/FileAttachment":
            raise _Unreadable("embedded_files")
        for key in ("/Contents", "/T", "/RC"):
            value = annotation.get(key)
            if value:
                texts.append(str(value))
    return texts


def _read_zip_member(archive: zipfile.ZipFile, name: str, budget: List[int]) -> bytes:
    """A member's bytes, never more than what is left of the expanded-size budget."""
    with archive.open(name) as member:
        data = member.read(budget[0] + 1)
    if len(data) > budget[0]:
        raise _Unreadable("too_large")
    budget[0] -= len(data)
    return data


def _parse_xml(
    data: bytes,
    start: Optional[Callable[[str, Dict[str, str]], None]] = None,
    end: Optional[Callable[[str], None]] = None,
    text: Optional[Callable[[str], None]] = None,
) -> None:
    """Runs a Word part through the XML parser with no DTD at all: Word never writes one,
    and a DTD is how entity expansion and external entities get into a parser. Element
    names reach the callbacks without their namespace."""

    def refuse(*_args: Any) -> Any:
        raise _Unreadable("malformed")

    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.UnparsedEntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = refuse
    if start is not None:
        parser.StartElementHandler = lambda name, attrs: start(_local(name), attrs)
    if end is not None:
        parser.EndElementHandler = lambda name: end(_local(name))
    if text is not None:
        parser.CharacterDataHandler = text
    parser.Parse(data, True)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _word_body_text(data: bytes, deadline: float) -> str:
    pieces: List[str] = []
    inside: List[bool] = [False]

    def start(name: str, _attrs: Dict[str, str]) -> None:
        if name in _WORD_TEXT_TAGS:
            inside[0] = True

    def end(name: str) -> None:
        if name in _WORD_TEXT_TAGS:
            inside[0] = False
        elif name in _WORD_TAB_TAGS:
            pieces.append("\t")
        elif name in _WORD_BREAK_TAGS:
            pieces.append("\n")
        elif name == "p":
            pieces.append("\n")
            _deadline_check(deadline)

    def text(value: str) -> None:
        if inside[0]:
            pieces.append(value)

    _parse_xml(data, start, end, text)
    return "".join(pieces)


def _all_text(data: bytes) -> str:
    pieces: List[str] = []

    def end(_name: str) -> None:
        pieces.append("\n")

    _parse_xml(data, end=end, text=pieces.append)
    return "\n".join(line.strip() for line in "".join(pieces).splitlines() if line.strip())


def _external_targets(data: bytes) -> str:
    """The addresses a Word file links to (a mailto: link names a person)."""
    targets: List[str] = []

    def start(name: str, attrs: Dict[str, str]) -> None:
        if name == "Relationship" and attrs.get("TargetMode") == "External" and attrs.get("Target"):
            targets.append(attrs["Target"])

    _parse_xml(data, start=start)
    return "\n".join(targets)


def _looks_like_xml(data: bytes) -> bool:
    return data.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<")


def _docx_text(data: bytes, max_bytes: int, deadline: float, declared: bool = False) -> Optional[str]:
    """A Word file's text; None when the zip is not a Word document.

    `declared`: the part says it is a Word file, so a zip that is not one, or bytes that are
    not a zip, are unreadable rather than left alone.
    """
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, ValueError, OSError, EOFError, NotImplementedError):
        if declared:
            raise _Unreadable("malformed") from None
        return None
    names = [info.filename for info in infos]
    if len(data) > max_bytes:
        raise _Unreadable("too_large")
    try:
        if len(set(names)) != len(names):
            # Two members with one name: readers differ on which one they open (this one
            # opens the last), so the text read here may not be the text another reads.
            raise _Unreadable("malformed")
        if any(info.flag_bits & 0x1 for info in infos):
            raise _Unreadable("encrypted")
        budget = [_WORD_MAX_EXPANDED_BYTES]
        if not _is_word_package(archive, names, budget):
            if declared:
                raise _Unreadable("malformed")
            return None
        if any(name.startswith("word/embeddings/") for name in names):
            raise _Unreadable("embedded_files")
        parts: List[str] = []
        # The main part first, then every other XML part of the package: Word finds its parts
        # through relationships, so a header or the body itself may sit at any path.
        ordered = sorted(names, key=lambda name: (name != "word/document.xml", name))
        for name in ordered:
            if name.endswith("/"):
                continue
            _deadline_check(deadline)
            member = _read_zip_member(archive, name, budget)
            if name.endswith(".rels"):
                parts.append(_external_targets(member))
            elif _WORD_OTHER_TEXT_PART.fullmatch(name) or name in _WORD_PROPERTY_PARTS:
                parts.append(_all_text(member))
            elif _looks_like_xml(member):
                parts.append(_word_body_text(member, deadline))
        return "\n\n".join(part.strip("\n") for part in parts if part.strip())
    except _Unreadable:
        raise
    except Exception as error:  # noqa: BLE001
        logger.warning("A Word document could not be read (%s)", type(error).__name__)
        raise _Unreadable("malformed") from None


# --- The pass over the request ------------------------------------------------------------


@dataclass
class _Limits:
    max_bytes: int
    max_pages: int
    seconds: float


def _limits() -> _Limits:
    return _Limits(
        int(settings.DOCUMENT_SCAN_MAX_BYTES),
        int(settings.DOCUMENT_SCAN_MAX_PAGES),
        float(settings.DOCUMENT_SCAN_TIMEOUT_SECONDS),
    )


def _read(found: _Found, limits: _Limits) -> Optional[Tuple[str, str]]:
    """(kind, text) of a document; None when the bytes are not a PDF or Word file.

    Raises _KindUnreadable when they are one and it cannot be read in full. Bytes that can
    be read as both a PDF and a Word file are read as both, and the text of each is scanned.
    """
    uri_media_type, payload = _payload_of(found.encoded)
    declared = _declared(found, uri_media_type)
    data = _decode(payload)
    if data is None:
        # Not base64: the request walk handles the string as text (it is not a file anyone
        # can open as sent).
        return None
    kinds = _kinds(data, declared)
    if not kinds:
        return None
    deadline = time.monotonic() + limits.seconds
    texts: List[Tuple[str, str]] = []
    for kind in kinds:
        label = "pdf" if kind == "pdf" else "docx"
        try:
            if kind == "pdf":
                if len(data) > limits.max_bytes:
                    raise _Unreadable("too_large")
                texts.append(("pdf", _pdf_text(data, limits.max_pages, deadline)))
                continue
            text = _docx_text(data, limits.max_bytes, deadline, declared=declared == "docx")
        except _Unreadable as error:
            raise _KindUnreadable(label, error.reason) from None
        except Exception as error:  # noqa: BLE001
            # Any other failure while reading is a document not read: refused like a malformed
            # one, never left to the request's failure mode, whose fallback does not open documents.
            logger.warning("A document could not be read (%s)", type(error).__name__)
            raise _KindUnreadable(label, "malformed") from None
        if text is not None:
            texts.append(("docx", text))
    if not texts:
        return None
    return texts[0][0], "\n\n".join(text for _kind, text in texts if text)


class _KindUnreadable(Exception):
    def __init__(self, kind: str, reason: str) -> None:
        super().__init__(reason)
        self.kind = kind
        self.reason = reason


def _count(kind: str, outcome: str) -> None:
    try:
        from llm_shield_proxy.observability.metrics import llm_shield_documents_scanned_total

        llm_shield_documents_scanned_total.labels(kind=kind, outcome=outcome).inc()
    except Exception as error:  # noqa: BLE001
        logger.debug("Document metric not recorded (%s)", type(error).__name__)


def prepare(payload: Dict[str, Any], engine: Any, profile: Any) -> Dict[str, Any]:
    """The payload with each document that holds personal data replaced by its text, under
    DOCUMENT_SCAN=redact. The input is not changed: a copy is made along each changed path.

    Raises DocumentRefused for a document with personal data under DOCUMENT_SCAN=block, and
    for one that cannot be read under DOCUMENT_SCAN_UNREADABLE=refuse.
    """
    mode = settings.DOCUMENT_SCAN
    if mode == "off":
        return payload
    from llm_shield_proxy.engines.pii_engine import normalize_and_desmuggle, safe_json_path

    limits = _limits()

    def check(node: Dict[str, Any], path: str) -> Optional[Dict[str, Any]]:
        """The object with each document that holds personal data replaced; None when none does."""
        replaced: Optional[Dict[str, Any]] = None
        for found in _documents_at(node):
            text = text_to_send(found, path)
            if text is not None:
                replaced = found.replace(node if replaced is None else replaced, text)
        return replaced

    def text_to_send(found: _Found, path: str) -> Optional[str]:
        """The text that replaces a document; None when the document goes out as it is."""
        try:
            read = _read(found, limits)
        except _KindUnreadable as error:
            # Only the exact value "forward" sends a document unread: a per-key value in
            # policies.yaml is not checked against the setting's choices, and a mistyped one
            # (say "block") must refuse, not forward.
            refuse = settings.DOCUMENT_SCAN_UNREADABLE != "forward" or error.reason in _ALWAYS_REFUSED
            _count(error.kind, "unreadable_refused" if refuse else "unreadable_forwarded")
            if refuse:
                raise DocumentRefused(path, error.kind, reason=error.reason) from None
            logger.warning(
                "A %s at '%s' %s; it was forwarded unread (DOCUMENT_SCAN_UNREADABLE=forward)",
                _KIND_LABELS.get(error.kind, "document"),
                safe_json_path(path) if path else "<root>",
                REASONS.get(error.reason, REASONS["malformed"]),
            )
            return None
        if read is None:
            return None
        kind, text = read
        spans = engine._request_text_spans(normalize_and_desmuggle(text), profile) if text else []
        if not spans:
            _count(kind, "clean")
            return None
        if mode != "redact":
            _count(kind, "refused_pii")
            types = tuple(sorted({span[2] for span in spans}))
            raise DocumentRefused(path, kind, entity_types=types)
        _count(kind, "redacted")
        return _with_file_name(found.filename, text)

    def visit(value: Any, path: str, depth: int) -> Any:
        if depth > _MAX_DEPTH:
            return value
        if isinstance(value, dict):
            replaced = check(value, path)
            if replaced is not None:
                return replaced
            changed: Optional[Dict[str, Any]] = None
            for key, item in value.items():
                if not isinstance(item, (dict, list)):
                    continue
                new_item = visit(item, f"{path}.{key}" if path else str(key), depth + 1)
                if new_item is not item:
                    if changed is None:
                        changed = dict(value)
                    changed[key] = new_item
            return changed if changed is not None else value
        if isinstance(value, list):
            changed_list: Optional[List[Any]] = None
            for index, item in enumerate(value):
                if not isinstance(item, (dict, list)):
                    continue
                new_item = visit(item, f"{path}[{index}]", depth + 1)
                if new_item is not item:
                    if changed_list is None:
                        changed_list = list(value)
                    changed_list[index] = new_item
            return changed_list if changed_list is not None else value
        return value

    return visit(payload, "", 0)


def _scan_turned_on() -> str:
    """Where DOCUMENT_SCAN is on: the global setting, or a role in policies.yaml. Empty when off."""
    if settings.DOCUMENT_SCAN != "off":
        return f"DOCUMENT_SCAN={settings.DOCUMENT_SCAN}"
    policies = getattr(settings, "_flattened_policies", None) or {}
    for policy in policies.values():
        if isinstance(policy, Mapping) and policy.get("DOCUMENT_SCAN", "off") != "off":
            return f"DOCUMENT_SCAN={policy['DOCUMENT_SCAN']} (set for a role in policies.yaml)"
    return ""


def reader_problem() -> str:
    """Why DOCUMENT_SCAN cannot run here: it is on, globally or for a role, and the PDF reader
    is not installed. Empty when it can."""
    where = _scan_turned_on()
    if not where:
        return ""
    try:
        import pypdf  # noqa: F401
    except ImportError:
        return (
            f"{where} needs the PDF reader pypdf, which is not installed. "
            'Install it with pip install "llm-shield-proxy[documents]", or set DOCUMENT_SCAN=off.'
        )
    return ""
