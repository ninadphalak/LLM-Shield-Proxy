"""A long list of identifiers is text, not an attachment.

Past `PAYLOAD_MAX_REDACT_STRING_LENGTH` a string is treated as a blob, and only its edges
are inspected, when it looks like encoded binary. "Looks like" used to mean only "every
character is in the base64 alphabet once line breaks are removed". Digits and dashes are in
that alphabet, so a column of card numbers, SSNs, phone numbers, IBANs or national ids, one
per line, the shape of a CSV column or a query result an agent passes to or gets back from a
tool, was taken for an attachment and its middle reached the provider.

A string is now a blob only when it behaves like encoded binary: the base64 alphabet, a
realistic share of digits and both letter cases, uniform line lengths when wrapped, valid
base64 length, and sample windows that decode to bytes that are not mostly printable text.
Anything else is scanned in full; the per-request scan budget bounds the cost.
"""

from __future__ import annotations

import base64
import json
import random
import struct
import zlib

import pytest

from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import PIIEngine, _is_blob
from llm_shield_proxy.engines.vault import Vault
from tests.test_long_text_is_scanned_in_full import SHAPES, _with_text

CEILING = 8192


def _luhn(prefix: str) -> str:
    total = 0
    for position, digit in enumerate(reversed([int(c) for c in prefix])):
        if position % 2 == 0:
            digit *= 2
            digit -= 9 if digit > 9 else 0
        total += digit
    return prefix + str((10 - total % 10) % 10)


# Each kind: a function from an index to one value the detectors find on its own, and the
# separator between values.
LIST_KINDS = {
    "card numbers one per line": (lambda i: _luhn("4111111%08d" % i), "\n"),
    "SSNs one per line": (lambda i: "219-09-%04d" % (1000 + i % 9000), "\n"),
    "SSNs dash-joined": (lambda i: "219-09-%04d" % (1000 + i % 9000), "-"),
    "phone numbers one per line": (lambda i: "415555%04d" % (i % 10000), "\n"),
    "phone numbers with +1 one per line": (lambda i: "+1415555%04d" % (i % 10000), "\r\n"),
    "IBANs one per line": (lambda i: "DE89370400440532013000", "\n"),
    "long digit runs one per line": (lambda i: "%026d" % (10**25 + i * 7919), "\n"),
}
MIDDLE_VALUES = {
    "IBANs one per line": "GB82WEST12345698765432",
}


# Empty cells ("n/a", all in the base64 alphabet). They open and close each list, the way a
# column export often starts and ends with rows that have no value, so the first and last
# 256 characters of the string carry nothing a detector flags and only a full scan finds the
# values in the middle.
EDGE_ROWS = 80


def _value_list(kind: str, size: int) -> tuple[str, str]:
    """`size` bytes of one kind of identifier, with one known value in the middle."""
    make, separator = LIST_KINDS[kind]
    edge = separator.join(["n/a"] * EDGE_ROWS)
    values = []
    while sum(len(v) + len(separator) for v in values) + 2 * len(edge) < size:
        values.append(make(len(values)))
    middle = len(values) // 2
    known = MIDDLE_VALUES.get(kind, values[middle])
    values[middle] = known
    text = separator.join([edge, *values, edge])
    assert len(text) > CEILING and text.index(known) > 1000 and len(text) - text.index(known) > 1000
    return text, known


@pytest.fixture
def engine():
    return PIIEngine(enable_tier2=False, enable_tier3=False)


@pytest.fixture(autouse=True)
def default_settings(monkeypatch):
    monkeypatch.setattr(settings, "UNMAPPED_BLOB_POLICY", "warn")
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", True)
    monkeypatch.setattr(settings, "PAYLOAD_MAX_REDACT_STRING_LENGTH", CEILING)


PLAIN_MESSAGE = {"messages": [{"role": "user", "content": "TEXT"}]}


@pytest.mark.parametrize("size", [9 * 1024, 100 * 1024], ids=["9KB", "100KB"])
@pytest.mark.parametrize("kind", sorted(LIST_KINDS))
@pytest.mark.parametrize("shape", sorted(SHAPES) + ["plain message text"])
def test_a_value_in_the_middle_of_a_long_identifier_list_never_reaches_the_provider(engine, shape, kind, size):
    text, known = _value_list(kind, size)
    payload = _with_text(PLAIN_MESSAGE if shape == "plain message text" else SHAPES[shape], text)

    sent = json.dumps(engine.redact_payload(payload, Vault(synthetic=False)))

    assert known not in sent


@pytest.mark.parametrize("kind", sorted(LIST_KINDS))
def test_an_identifier_list_is_not_a_blob(kind):
    text, _known = _value_list(kind, 100 * 1024)
    assert not _is_blob(text, CEILING)


@pytest.mark.parametrize(
    "text",
    [
        "1234567890" * 2000,  # one digit run
        "\n".join("%012d" % i for i in range(2000)),  # digit runs, one per line
        "-".join("%04d" % i for i in range(4000)),  # dash-joined digit groups
        "\n".join("AB%06dC" % i for i in range(2000)),  # upper case and digits only
        "\n".join("user_%d_ok" % i for i in range(2000)),  # identifiers, uneven lines
        "SGVsbG8sIHdvcmxkIQ==" * 1000,  # base64, but of printable text
        base64.b64encode(("Card 4111 1111 1111 1111, SSN 219-09-9999\n" * 400).encode()).decode(),
    ],
    ids=["digit-run", "digit-lines", "dash-joined-groups", "upper-and-digits", "uneven-lines", "base64-of-text", "base64-of-a-pii-list"],
)
def test_text_shaped_like_the_base64_alphabet_is_not_a_blob(text):
    assert len(text) > CEILING
    assert not _is_blob(text, CEILING)


# Property-style: real binary, however it is encoded, is still an attachment.


def _png(size: int, rng: random.Random) -> bytes:
    raw = bytes(rng.getrandbits(8) for _ in range(size))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = chunk(b"IHDR", struct.pack(">IIBBBBB", 256, 256, 8, 2, 0, 0, 0))
    return b"\x89PNG\r\n\x1a\n" + header + chunk(b"IDAT", zlib.compress(raw, 1)) + chunk(b"IEND", b"")


def _pdf(size: int, rng: random.Random) -> bytes:
    words = " ".join(rng.choice(["invoice", "total", "amount", "due"]) for _ in range(size // 40)).encode()
    image = bytes(rng.getrandbits(8) for _ in range(size))
    stream = zlib.compress(words)
    return (
        b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        + b"4 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream\nendobj\n"
        + b"5 0 obj\n<< /Subtype /Image /Length %d >>\nstream\n" % len(image) + image + b"\nendstream\nendobj\n%%EOF\n"
    )


def _encodings(data: bytes):
    for alphabet, encode in (("standard", base64.b64encode), ("urlsafe", base64.urlsafe_b64encode)):
        text = encode(data).decode()
        yield f"{alphabet}", text
        yield f"{alphabet}-unpadded", text.rstrip("=")
        for width in (64, 76):
            yield f"{alphabet}-wrapped-{width}", "\n".join(text[i : i + width] for i in range(0, len(text), width))
            yield f"{alphabet}-wrapped-{width}-crlf", "\r\n".join(text[i : i + width] for i in range(0, len(text), width))


@pytest.mark.parametrize("seed", range(4))
@pytest.mark.parametrize("size", [7_000, 40_000, 300_000])
@pytest.mark.parametrize("kind", ["random", "png", "pdf"])
def test_real_binary_in_any_base64_encoding_is_a_blob(kind, size, seed):
    rng = random.Random(seed * 1000 + size)
    data = {"random": lambda: rng.randbytes(size), "png": lambda: _png(size, rng), "pdf": lambda: _pdf(size, rng)}[kind]()
    for name, text in _encodings(data):
        assert _is_blob(text, CEILING), f"{kind} {size} B as {name} was not taken for a blob"


def test_a_base64_data_uri_is_still_a_blob_whatever_its_length():
    assert _is_blob("data:image/png;base64," + base64.b64encode(b"\x89PNG\r\n" + bytes(range(256))).decode(), CEILING)


@pytest.mark.parametrize("prefix", ["data:", "DATA:", "Data:", "dAtA:", "DaTa:", "datA:"])
def test_a_base64_data_uri_is_a_blob_in_any_letter_case(prefix, engine):
    """The URI scheme is case-insensitive (RFC 3986), so `dAtA:` is still declared media."""
    # Random bytes, as an encoded image is: a byte ramp spells "0123456789", which the edge
    # probe (now applied to data: URIs too) rightly reads as a digit run.
    image = b"\x89PNG\r\n" + random.Random(5).randbytes(2048)
    uri = prefix + "image/png;base64," + base64.b64encode(image).decode()

    assert _is_blob(uri, CEILING)
    payload = _with_text(SHAPES["anthropic tool_use.input"], uri)
    assert uri in json.dumps(engine.redact_payload(payload, Vault(synthetic=False)))


@pytest.mark.parametrize("size", [24, 64, 150, 600, 1500])
def test_a_small_binary_data_uri_without_a_file_signature_is_still_a_blob(size):
    """Random bytes this short cannot reach 7.5 bits per byte; the bar scales with the sample."""
    payload = base64.b64encode(random.Random(size).randbytes(size)).decode()

    assert _is_blob("data:application/octet-stream;base64," + payload, CEILING)


def test_a_data_uri_holding_a_list_of_identifiers_is_not_a_blob():
    payload = "-".join(["Ab12cd"] * 40)[:236]

    assert not _is_blob("data:application/octet-stream;base64," + payload, CEILING)
