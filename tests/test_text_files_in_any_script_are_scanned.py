"""A text file sent as base64 is scanned whatever its script; a binary file goes out as sent.

Four request shapes carry a file as bare base64: a Bedrock Converse document, an Anthropic base64
source, an OpenAI file part and a Gemini inline part. UTF-8, and UTF-16 with its byte order mark,
are text whatever share of the bytes is ASCII.
"""

from __future__ import annotations

import base64
import copy
import io
import random
import struct
import wave
import zipfile
import zlib
from typing import Any, Callable, Dict, Tuple

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import is_binary, pii_engine
from llm_shield_proxy.engines.vault import Vault

EMAIL = "marta.kowalczyk@example.org"
SSN = "123-45-6789"

SENTENCES = {
    "russian": "Пожалуйста, проверьте план доставки на северный склад. ",
    "japanese": "北の倉庫への配送計画を確認してください。よろしくお願いします。",
    "arabic": "يرجى مراجعة خطة الشحن إلى المستودع الشمالي. ",
    "hindi": "कृपया उत्तरी गोदाम के लिए शिपिंग योजना की समीक्षा करें। ",
    "greek": "Παρακαλώ ελέγξτε το σχέδιο αποστολής για τη βόρεια αποθήκη. ",
    "thai": "โปรดตรวจสอบแผนการจัดส่งสำหรับคลังสินค้าทางเหนือ ",
    "korean": "북쪽 창고의 배송 계획을 검토해 주세요. ",
    "accented latin": "Vérifiez le plan d'expédition à l'entrepôt où était prévue la réunion. ",
}
CODECS = {
    "utf-8": lambda text: text.encode("utf-8"),
    "utf-16-le": lambda text: b"\xff\xfe" + text.encode("utf-16-le"),
    "utf-16-be": lambda text: b"\xfe\xff" + text.encode("utf-16-be"),
}


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _user(block: Dict[str, Any]) -> Dict[str, Any]:
    return {"messages": [{"role": "user", "content": [block]}]}


Shape = Tuple[Callable[[str, bool], Dict[str, Any]], Callable[[Dict[str, Any]], str]]
# name: (a request carrying the base64, with or without saying that it is text; where it is)
SHAPES: Dict[str, Shape] = {
    "converse": (
        lambda data, says: _user({"document": {"name": "a", "format": "txt" if says else "doc", "source": {"bytes": data}}}),
        lambda body: body["messages"][0]["content"][0]["document"]["source"]["bytes"],
    ),
    "anthropic": (
        lambda data, says: _user({"type": "document", "source": {
            "type": "base64", "media_type": "text/plain" if says else "application/octet-stream", "data": data}}),
        lambda body: body["messages"][0]["content"][0]["source"]["data"],
    ),
    "openai": (
        lambda data, says: _user({"type": "file", "file": {"filename": "a.txt" if says else "a", "file_data": data}}),
        lambda body: body["messages"][0]["content"][0]["file"]["file_data"],
    ),
    "gemini": (
        lambda data, says: {"contents": [{"role": "user", "parts": [{"inlineData": {
            "mimeType": "text/plain" if says else "application/octet-stream", "data": data}}]}]},
        lambda body: body["contents"][0]["parts"][0]["inlineData"]["data"],
    ),
}


@pytest.fixture(autouse=True)
def default_settings(monkeypatch):
    for name, value in (("ENABLE_DEEP_PAYLOAD_REDACTION", True), ("PAYLOAD_PROTECTED_KEYS", ""),
                        ("REFERENCE_FIELD_SCAN", "structured"), ("UNMAPPED_BLOB_POLICY", "warn"),
                        ("DOCUMENT_SCAN", "off")):
        monkeypatch.setattr(settings, name, value)


def _through(shape: str, data: bytes, says_text: bool) -> bytes:
    build, read = SHAPES[shape]
    sent = pii_engine.redact_payload(build(_b64(data), says_text), Vault(synthetic=False))
    return base64.b64decode(read(sent), validate=True)


def _text(sentence: str, size: str) -> str:
    """Two values in text: under 128 base64 characters, about 2 KB, about 20 KB."""
    values = f"{EMAIL} {SSN}"
    if size == "short":
        return sentence[:3] + " " + values
    half = sentence * ({"2 KB": 1_000, "20 KB": 10_000}[size] // len(sentence.encode("utf-8")))
    return f"{half}{values}\n{half}"


@pytest.mark.parametrize("says_text", [True, False], ids=["declared", "undeclared"])
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("codec", CODECS)
@pytest.mark.parametrize("script", SENTENCES)
def test_values_in_a_text_file_are_replaced(script, codec, shape, says_text):
    for size in ("short", "2 KB", "20 KB"):
        text = _text(SENTENCES[script], size)
        received = _through(shape, CODECS[codec](text), says_text).decode(codec[:6] if codec != "utf-8" else codec)
        assert EMAIL not in received and SSN not in received, size
        assert "[EMAIL_1]" in received, size
        assert received.lstrip("\ufeff")[:3] == text[:3], size


@pytest.mark.parametrize("says_text", [True, False], ids=["declared", "undeclared"])
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("codec", CODECS)
@pytest.mark.parametrize("script", SENTENCES)
def test_a_text_file_with_nothing_to_replace_arrives_as_sent(script, codec, shape, says_text):
    for repeats in (1, 25, 250):
        data = CODECS[codec](SENTENCES[script] * repeats)
        assert _through(shape, data, says_text) == data


@pytest.mark.parametrize("shape", SHAPES)
def test_a_file_that_says_it_is_text_is_scanned_in_an_unknown_character_set(shape):
    text = "Größe und Maße der Tür: überprüfen. äöüÄÖÜß " * 20 + EMAIL
    received = _through(shape, text.encode("cp1252"), True).decode("cp1252")
    assert EMAIL not in received and received.startswith("Größe und Maße")


def _zip(names: Tuple[str, ...]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in names:
            archive.writestr(name, "<x>plain content</x>" * 50)
    return out.getvalue()


def _png(noise: bytes) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    rows = b"".join(b"\0" + noise[i * 96 : i * 96 + 96] for i in range(32))
    header = struct.pack(">IIBBBBB", 32, 32, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def _wav(noise: bytes) -> bytes:
    out = io.BytesIO()
    with wave.open(out, "wb") as sound:
        sound.setnchannels(1)
        sound.setsampwidth(2)
        sound.setframerate(8000)
        sound.writeframes(noise)
    return out.getvalue()


NOISE = random.Random(11).randbytes(30_000)
FILES = {
    "png": _png(NOISE),
    "jpeg": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01" + NOISE + b"\xff\xd9",
    "gif": b"GIF89a\x20\x00\x20\x00\xf7\x00\x00" + NOISE + b"\x00;",
    "webp": b"RIFF" + struct.pack("<I", len(NOISE) + 4) + b"WEBPVP8 " + NOISE,
    "pdf": b"%PDF-1.7\n1 0 obj\n<< /Length 30000 >>\nstream\n" + NOISE + b"\nendstream\nendobj\nxref\n0 1\n"
           b"0000000000 65535 f \ntrailer\n<< /Size 1 >>\nstartxref\n30060\n%%EOF\n",
    "docx": _zip(("[Content_Types].xml", "word/document.xml")),
    "xlsx": _zip(("[Content_Types].xml", "xl/workbook.xml", "xl/worksheets/sheet1.xml")),
    "zip": _zip(("notes.txt",)),
    "mp4": b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + NOISE,
    "wav": _wav(NOISE),
}


@pytest.mark.parametrize("says_text", [True, False], ids=["declared", "undeclared"])
@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("name", FILES)
def test_a_binary_file_arrives_as_sent(name, shape, says_text):
    assert is_binary(_b64(FILES[name]))
    assert _through(shape, FILES[name], says_text) == FILES[name]


def test_random_bytes_are_binary():
    rng = random.Random(2026)
    sizes = [96] * 500 + [rng.randint(97, 4096) for _ in range(1300)] + [rng.randint(4097, 65536) for _ in range(199)] + [65536]
    taken_for_text = [size for size in sizes if not is_binary(_b64(rng.randbytes(size)))]
    assert len(sizes) == 2000 and taken_for_text == []


@pytest.mark.parametrize("shape", SHAPES)
def test_random_bytes_arrive_as_sent(shape):
    rng = random.Random(7)
    for size in (96, 700, 5_000, 40_000):
        data = rng.randbytes(size)
        assert _through(shape, data, False) == data


def test_a_data_uri_in_a_converse_source_is_read_by_its_own_type():
    build, read = SHAPES["converse"]
    text = "data:text/plain;base64," + _b64(f"Mail {EMAIL} today".encode())
    received = read(pii_engine.redact_payload(build(text, False), Vault(synthetic=False)))
    assert received.startswith("data:text/plain;base64,")
    assert base64.b64decode(received.split(",")[1]).decode() == "Mail [EMAIL_1] today"

    picture = build("data:image/png;base64," + _b64(FILES["png"]), False)
    assert pii_engine.redact_payload(copy.deepcopy(picture), Vault(synthetic=False)) == picture


# The cost of telling text from binary does not grow with the value.

TEN_MIB = 10 * 1024 * 1024 // 4 * 4


def _cyrillic(length: int) -> bytes:
    return (SENTENCES["russian"].encode("utf-8") * (length // 50))[:length]


def _large(start: bytes, end: bytes = b"") -> str:
    """10 MiB of base64: a binary body between the given first and last bytes."""
    body = random.Random(5).randbytes(TEN_MIB // 4 * 3 - len(start) - len(end))
    return _b64(start + body + end)


LARGE = {
    "ASCII head": lambda: _large(b"plain ASCII header line\n" * 40),
    "Cyrillic head": lambda: _large(_cyrillic(1_000)),
    "Cyrillic head and tail": lambda: _large(_cyrillic(4_000), _cyrillic(4_000)),
    "UTF-16 head": lambda: _large(b"\xff\xfe" + (SENTENCES["russian"] * 20).encode("utf-16-le")),
}


@pytest.fixture
def decoded_characters(monkeypatch):
    """The characters handed to the base64 decoder."""
    original, sizes = base64.b64decode, []

    def counting(value, *args, **kwargs):
        sizes.append(len(value))
        return original(value, *args, **kwargs)

    monkeypatch.setattr(base64, "b64decode", counting)
    return sizes


@pytest.mark.parametrize("name", LARGE)
def test_a_large_binary_file_is_told_apart_from_a_few_samples(decoded_characters, name):
    value = LARGE[name]()
    assert len(value) == TEN_MIB
    for candidate in (value, "data:application/octet-stream;base64," + value):
        decoded_characters.clear()
        assert is_binary(candidate)
        assert 0 < sum(decoded_characters) <= 32_768


@pytest.mark.parametrize("shape", SHAPES)
def test_a_large_binary_file_goes_through_the_request_walk_on_samples(decoded_characters, shape):
    build, read = SHAPES[shape]
    value = LARGE["ASCII head"]()
    sent = pii_engine.redact_payload(build(value, False), Vault(synthetic=False))
    assert read(sent) == value
    assert sum(decoded_characters) <= 65_536


@pytest.mark.parametrize("codec", CODECS)
@pytest.mark.parametrize("script", SENTENCES)
def test_a_sample_may_cut_a_character_in_two(script, codec):
    """Files a little longer than one another, so that the samples start at every offset."""
    for extra in range(8):
        text = "x" * extra + SENTENCES[script] * 300 + "\U0001f600" * 4_000
        assert not is_binary(_b64(CODECS[codec](text))), extra


@pytest.mark.parametrize("shape", SHAPES)
def test_a_long_text_file_with_one_bad_byte_is_still_scanned(shape):
    text = (SENTENCES["russian"] * 100).encode("utf-8")
    data = text + b"\xff " + EMAIL.encode() + b" " + text * 3
    assert EMAIL.encode() not in _through(shape, data, False)
