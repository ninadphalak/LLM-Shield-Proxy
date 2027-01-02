"""Values that only look like a detected type, checked at the HTTP boundary.

The detection scorecard's clean texts showed which ordinary text the proxy rewrote. These
rules cover a database URL's user on a private host read as an email, a bare nine-digit run or
two groups of four digits read as a phone, and a card-shaped number with no issuer prefix that
fails Luhn. Each number is still replaced next to a word that says what it is. Version and
build numbers are not covered: "version 10.20.30.40" may name a real host, and a number
glued to a dotted build number may be a real phone.
Each rule here has a test that the lookalike reaches the provider unchanged and a test that
the real value of the same shape is still replaced.
"""

from __future__ import annotations

import json
import random

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import header_scan
from llm_shield_proxy.engines import pii_engine as pii_engine_module
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}

client = TestClient(app)


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", False)


def _forwarded(text: str, httpx_mock) -> str:
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post(
        "/v1/chat/completions",
        headers=BYOK,
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}]},
    )
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]


# --- Lookalikes reach the provider unchanged ---------------------------------------------------

LOOKALIKES = [
    "DATABASE_URL=postgres://app@db.internal:5432/orders",
    "BROKER_URL=amqp://worker@queue.local:5672/",
    "Order 857436502 was split into 5 shipments.",
    "Pick an integer between 100000000 and 999999999.",
    "Lot 2023-0441-B passed inspection.",
    "Batch code 6770657476441275 failed the checksum.",
    "ISBN 978-0-306-40615-7 for the citation.",
    "Batch 12 6770657476441275 and lot 1 9900123456789015.",
]


@pytest.mark.parametrize("text", LOOKALIKES)
def test_a_lookalike_reaches_the_provider_unchanged(text, httpx_mock):
    assert _forwarded(text, httpx_mock) == text


# The cells of a table with one space between them. Together they have as many digits as a card.
COLUMNS = {
    "df": "Filesystem 1K-blocks Used Available\n/dev/vda 264212084 11912392 252248700 5% /",
    "df, valid as a card": "/dev/vda 411111111 1111111 252248700 5% /",
    "ps aux": "root 4511 12.5 1865252 744920 ? Sl\nroot 412 4 756856 561012 ? Ss",
    "/proc/net/dev": "  eth0: 1168503763 1844062    0    0    0",
    "/proc/diskstats": "  7 0 loop0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0",
    "/proc/stat": "cpu  614974 0 30466 231685 13610 0 1362 176 0 0",
    "cksum": "3641643256 5046 /etc/host.conf",
    "a sum": "1 865252 744920 51",
}


@pytest.mark.parametrize("name", COLUMNS)
def test_the_columns_of_a_table_are_sent_as_written(name, httpx_mock):
    assert _forwarded(COLUMNS[name], httpx_mock) == COLUMNS[name]


@pytest.mark.parametrize("separator", [" ", "-"])
@pytest.mark.parametrize(
    "groups",
    ["4111 1111 1111 1111", "3782 822463 10005", "3056 930902 5904", "41111111 11111111", "6304 0000 0000 0000 000"],
)
@pytest.mark.parametrize("line", ["{}", "5 {}", "264212084 {} 5%", "card {}", "a {}, b"])
def test_a_card_in_its_groups_is_still_replaced(line, groups, separator, httpx_mock):
    sent = _forwarded(line.format(groups.replace(" ", separator)), httpx_mock)
    assert not any(group in sent for group in groups.replace("-", " ").split()), sent


@pytest.mark.parametrize("text", ["card 411111 1111111111", "visa: 41111 11111 111111"])
def test_a_card_in_other_groups_next_to_a_card_word_is_replaced(text, httpx_mock):
    assert "11111" not in _forwarded(text, httpx_mock)


# --- The real values of the same shapes are still replaced -------------------------------------

STILL_REPLACED = {
    "an IP address after another word": ("Connect to 10.20.30.40 now.", "10.20.30.40"),
    "an IP address after 'server'": ("server 4.2.1.0 is down", "4.2.1.0"),
    "an IP address after 'version'": ("the server is running version 10.20.30.40", "10.20.30.40"),
    "an IP address after 'firmware'": ("The firmware 10.20.30.40 build is stable.", "10.20.30.40"),
    "an email in a URL with no port": ("see https://alice.smith@example.com/x", "alice.smith@example.com"),
    "an email": ("mail alice.smith@example.com today", "alice.smith@example.com"),
    "a phone": ("call 415-555-0134 now", "415-555-0134"),
    "a phone with a country code": ("call +1 415 555 0134 now", "+1 415 555 0134"),
    "a phone with one dash": ("Call support at 212555-1234 today.", "212555-1234"),
    "a UK phone with one dash": ("try 0207946-0958 for the UK office.", "0207946-0958"),
    "a phone with one dot": ("Call support at 212555.1234 today.", "212555.1234"),
    "a phone after a dotted number": ("Reference 2024.212555.1234 in your reply.", "212555.1234"),
    "nine digits after 'SSN'": ("SSN 943836517 is on file.", "943836517"),
    "nine digits next to 'tax'": ("Verify that 943836517 matches the tax record.", "943836517"),
    "nine digits after 'social'": ("social: 943836517", "943836517"),
    "a nine-digit mobile after 'mobile'": ("mobile 612345678 after 6pm", "612345678"),
    "nine digits after a plus": ("WhatsApp +34 612345678", "612345678"),
    "a Hong Kong number after 'call'": ("call 2345 6789 after 5", "2345 6789"),
    "a Hong Kong number with its country code": ("+852 2345 6789", "2345 6789"),
    "four groups of four digits": ("ref 1234 5678 9012 3456 x", "1234 5678"),
    "a card number with an underscore after it": ("cc=4111 1111 1111 1111_", "4111"),
    "a store card that fails Luhn after 'card'": ("Store card 9900123456789015 on file.", "9900123456789015"),
    "a card that fails Luhn with a Visa prefix": ("Batch code 4096139566609581 failed.", "4096139566609581"),
    "a card that fails Luhn next to 'payment'": ("payment ref 6770657476441275", "6770657476441275"),
    "an email on a public domain in a URL with a port": (
        "SMTP_URL=smtp://alice.smith@gmail.com:587",
        "alice.smith@gmail.com",
    ),
}


@pytest.mark.parametrize("name", sorted(STILL_REPLACED))
def test_the_real_value_of_the_same_shape_is_still_replaced(name, httpx_mock):
    text, value = STILL_REPLACED[name]
    assert value not in _forwarded(text, httpx_mock)


CARDS = {
    "Visa": ("4111111111111111", "4111 1111 1111 1111"),
    "Mastercard": ("5555555555554444", "5555 5555 5555 4444"),
    "Amex": ("378282246310005", "3782 822463 10005"),
}


@pytest.mark.parametrize("card", [form for forms in CARDS.values() for form in forms])
@pytest.mark.parametrize("joint", [" ", "-"])
@pytest.mark.parametrize("stray", ["1", "12", "123", "1 2"])
def test_a_card_after_stray_digits_is_replaced(stray, joint, card, httpx_mock):
    sent = _forwarded(f"qty {stray}{joint}{card} ok", httpx_mock)
    assert card not in sent and card[-5:] not in sent, sent
    assert sent.startswith("qty ") and sent.endswith(" ok"), sent


def test_only_the_card_is_replaced(httpx_mock):
    assert _forwarded("qty 1 4111111111111111 ok", httpx_mock) == "qty 1 [CREDIT_CARD_1] ok"


# (text, what the provider gets). The stray digits are glued to the card, so the whole run is
# one stand-in; a group of its own before the run stays.
GLUED = [
    ("ref 14111111111111111 ok", "ref [CREDIT_CARD_1] ok"),
    ("ref 9994111111111111111 ok", "ref [CREDIT_CARD_1] ok"),
    ("ref 1112378282246310005 ok", "ref [CREDIT_CARD_1] ok"),
    ("ref 0005555555555554444, ok", "ref [CREDIT_CARD_1], ok"),
    ("127.0.0.14111111111111111", "127.0.0.[CREDIT_CARD_1]"),
    ("127.0.0.1 14111111111111111", "127.0.0.1 [CREDIT_CARD_1]"),
    ("0.0.0.0-14111111111111111", "0.0.0.0-[CREDIT_CARD_1]"),
    ("qty 1-14111111111111111 ok", "qty 1-[CREDIT_CARD_1] ok"),
    ("qty 1 41111111111111112 ok", "qty 1 [CREDIT_CARD_1] ok"),
    ("qty 12-4111111111111111 5 ok", "qty 12-[CREDIT_CARD_1] ok"),
    # Written in groups, with the stray digits glued to the first or the last group.
    ("ref 13782 822463 10005 ok", "ref [CREDIT_CARD_1] ok"),
    ("ref 993782-822463-10005 ok", "ref [CREDIT_CARD_1] ok"),
    ("qty 7 3782 822463 100051 ok", "qty 7 [CREDIT_CARD_1] ok"),
    ("qty 12-3056-930902-590412 ok", "qty 12-[CREDIT_CARD_1] ok"),
    ("qty 7 3056 930902 590412 ok", "qty 7 [CREDIT_CARD_1] ok"),
]


@pytest.mark.parametrize("text, sent", GLUED)
def test_a_card_glued_to_stray_digits_is_replaced(text, sent, httpx_mock):
    assert _forwarded(text, httpx_mock) == sent


@pytest.mark.parametrize("stray", ["1", "00", "999", "1024"])
@pytest.mark.parametrize(
    "card",
    [
        "4222222222222", "4111111111111111", "5555555555554444", "2223003122003222", "371449635398431",
        "30569309025904", "3530111333300000", "6011111111111117", "6200000000000005",
        # Maestro at 13, 16 and 19 digits, Mir, RuPay, and Switch at 18.
        "6759649826430", "6759649826438453", "6304000000000000000", "2200000000000004", "6070000000000002",
        "8200000000000001", "490300000000000000",
    ],
)
def test_a_card_of_every_issuer_is_found_at_either_end(card, stray, httpx_mock):
    sent = _forwarded(f"a 7-{stray}{card} b 7-{card}{stray} c", httpx_mock)
    assert card not in sent, sent


# Digit groups before the card (a date, an amount) fill the card shape, so it ends inside the card.
STRADDLED = [
    ("2026-12-21 3782 822463 10005 49.90 ok", "2026-12-21 [CREDIT_CARD_1] ok"),
    ("2026-12-21 3782 822463 10005", "2026-12-21 [CREDIT_CARD_1]"),
    ("2200353491736325 12/28 ok", "[CREDIT_CARD_1]/28 ok"),  # Mir, with digits only after it
    # "491979 08691 2026-12" passes the card checks by chance, and starts inside the card.
    ("28 123 83776 491979 08691 2026-12 ok", "28 123 [CREDIT_CARD_1][PHONE_1] ok"),
    ("2026-12-21-3782-822463-10005 ok", "2026-12-21-[CREDIT_CARD_1] ok"),
    ("2026-12-21 13782 822463 10005 ok", "2026-12-21 [CREDIT_CARD_1] ok"),
    ("2026-12-21 3782-822463-100051 ok", "2026-12-21 [CREDIT_CARD_1] ok"),
    ("12 34 13782-822463-10005 ok", "12 34 [CREDIT_CARD_1] ok"),
    ("2026-12-21 3782 822463 10005\u00e9", "2026-12-21 [CREDIT_CARD_1]\u00e9"),
    # The four dashes a card shape reads besides the ones of _DASH_1_8.
    *(
        (f"{before}3782{dash}822463{dash}10005{after}", f"{before}[CREDIT_CARD_1]{after}")
        for dash in ("\u02d7", "\u2015", "\u2043", "\u30fc")
        for before, after in (("2026-12-21 ", " ok"), ("12 34 56 78 ", ""))
    ),
]


@pytest.mark.parametrize("text, sent", STRADDLED)
def test_a_card_after_digit_groups_that_fill_the_shape_is_replaced(text, sent, httpx_mock):
    assert _forwarded(text, httpx_mock) == sent
    vault = Vault()
    assert vault.rehydrate(pii_engine.redact_text(text, vault)) == text


@pytest.mark.parametrize(
    "text",
    [
        "2026-12-21 3782 822463 10006 49.90",  # no Luhn check digit
        "2026-12-21 3782 822463 10005x",  # the last group is part of a word
        "2026-12-21 3782 822463, 10005",  # a comma ends the number
        "2026-12-21 3782\u2015822463\u201510006",  # no Luhn check digit
    ],
)
def test_digit_groups_that_are_no_card_are_sent_unchanged(text, httpx_mock):
    assert _forwarded(text, httpx_mock) == text


def test_text_and_headers_use_one_table_of_card_lengths():
    assert header_scan._CARD_LENGTHS is pii_engine_module._CARD_LENGTHS


@pytest.mark.parametrize("synthetic", [False, True])
@pytest.mark.parametrize("text", [text for text, _sent in GLUED])
def test_a_card_glued_to_stray_digits_is_restored(text, synthetic, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "test-secret-not-a-real-one")
    vault = Vault()
    sent = pii_engine.redact_text(text, vault)
    assert sent != text and "1111111111111" not in sent and "822463" not in sent
    assert vault.rehydrate(sent) == text


@pytest.mark.parametrize(
    "text",
    [
        "ref 14111111111111112 ok",  # no Luhn check digit
        "ref 19111111111111110 ok",  # no issuer prefix
        "ref 1234500000000000003 ok",  # the card shape would start after the fifth digit
        "at 1734800000123456788 ns",
        "Batch code 6624375101494274 failed",  # ends with fourteen digits that pass Luhn
        "max 9223372036854775808",
        "ref 1000036011524493900 ok",  # five digits before a 14-digit card
        "ref 100004057566828238 ok",  # five digits before a 13-digit card
    ],
)
def test_a_run_with_no_card_at_either_end_is_sent_unchanged(text, httpx_mock):
    assert _forwarded(text, httpx_mock) == text


def test_redact_lookalikes_replaces_them_as_before(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACT_LOOKALIKES", True)
    for text in LOOKALIKES:
        assert _forwarded(text, httpx_mock) != text, text


def _text_and_spans(rng, count):
    """`count` spans of a few types over a text of digits; many overlap, touch or repeat."""
    text = "".join(rng.choice("0123456789 -") for _ in range(count * 12 + 40))
    spans = []
    for _ in range(count):
        start = rng.randrange(len(text) - 30)
        end = start + rng.choice([1, 5, 9, 9, 16, 17, 19, 25])
        spans.append((start, end, rng.choice(["PHONE", "CREDIT_CARD", "SSN", "EMAIL"]), text[start:end]))
    return text, spans


def test_lookalikes_next_to_other_findings_are_judged_as_by_comparing_every_pair():
    rng = random.Random(4)
    dropped = 0
    for count in list(range(12)) * 120 + [200]:
        text, spans = _text_and_spans(rng, count)
        expected = []
        # Two lookalikes over each other say nothing for each other.
        real = [span for span in spans if not pii_engine_module._lookalike(text, span)]
        for span in spans:
            touched = any(other[2] != span[2] and other[0] < span[1] and span[0] < other[1] for other in real)
            again = {pii_engine_module._digits(other[3]) for other in real if other[2] != "EMAIL"}
            repeated = span[2] != "EMAIL" and pii_engine_module._digits(span[3]) in again
            if pii_engine_module._lookalike(text, span) and not touched and not repeated:
                span = pii_engine_module._card_inside(text, span)
                dropped += span is None
            if span is not None:
                expected.append(span)
        assert pii_engine_module._without_lookalikes(text, spans) == expected
    assert dropped > 50


def test_many_numbers_are_judged_without_comparing_every_pair():
    reads = 0

    class Span(tuple):
        def __getitem__(self, index):
            nonlocal reads
            reads += 1
            return super().__getitem__(index)

    number = "1234500000000000003 "
    count = 2000
    spans = [Span((i * 20, i * 20 + 19, "CREDIT_CARD", number[:19])) for i in range(count)]
    assert pii_engine_module._without_lookalikes(number * count, spans) == []
    assert reads < 20 * count


class _CountedText(str):
    """A text that counts the characters the rules read from it."""

    read = 0

    def __getitem__(self, index):
        part = super().__getitem__(index)
        self.read += len(part)
        return part

    def find(self, sub, start=0, end=None):
        end = len(self) if end is None else end
        found = super().find(sub, start, end)
        self.read += (end if found < 0 else found) - start
        return found

    def rfind(self, sub, start=0, end=None):
        end = len(self) if end is None else end
        found = super().rfind(sub, start, end)
        self.read += end - (start if found < 0 else found)
        return found


@pytest.mark.parametrize(
    "entity_type, number", [("CREDIT_CARD", "1234500000000000003, "), ("PHONE", "857436502, "), ("PHONE", "2023-0441, ")]
)
def test_the_text_read_for_each_number_does_not_grow_with_the_line(entity_type, number):
    def read_per_number(count):
        size, value = len(number), number[:-2]
        text = _CountedText(number * count)
        spans = [(i * size, i * size + size - 2, entity_type, value) for i in range(count)]
        assert pii_engine_module._without_lookalikes(text, spans) == []
        return text.read / count

    assert read_per_number(1600) < 2 * read_per_number(100)


def test_a_finding_that_only_touches_a_lookalike_does_not_keep_it():
    ssn, number = "536-22-8147", "1234500000000000003"
    after = [(0, 11, "SSN", ssn), (11, 30, "CREDIT_CARD", number)]
    assert pii_engine_module._without_lookalikes(ssn + number, after) == after[:1]
    before = [(0, 19, "CREDIT_CARD", number), (19, 30, "SSN", ssn)]
    assert pii_engine_module._without_lookalikes(number + ssn, before) == before[1:]


@pytest.mark.parametrize("text", ["pay by card\n1234500000000000003\ncard list", "total\n857436502\nphone list"])
def test_a_word_on_another_line_says_nothing_about_a_number(text, httpx_mock):
    assert _forwarded(text, httpx_mock) == text


def test_a_word_on_the_same_line_keeps_a_number_replaced(httpx_mock):
    assert _forwarded("pay by card 1234500000000000003", httpx_mock) == "pay by card [CREDIT_CARD_1]"


@pytest.mark.parametrize("row", ["5357 570 8742833 15567 933464", "390467 5710 7936986 5 21564", "6276 9651 32 617926 879262", " 3073 3602  414904 424333 python"])
def test_two_cells_of_a_row_of_numbers_are_no_phone(row):
    assert pii_engine.detect_spans(row) == []


@pytest.mark.parametrize(
    "row, value",
    [
        ("tel 570 8742833 15567 933464", "570 8742833"),
        ("12 3 0171 2345678 4", "0171 2345678"),
        ("12 3 +49 30 2345678 4", "+49 30 2345678"),
        ("212 555 0147 646 555 0188", "212 555 0147"),
        ("7 4111 1111 1111 1111 2", "4111 1111 1111 1111"),
        ("570 8742833", "570 8742833"),
    ],
)
def test_a_phone_or_card_in_such_a_row_is_still_found(row, value):
    assert any(value in span[3] for span in pii_engine.detect_spans(row))


def test_the_cell_before_a_phone_in_brackets_is_sent():
    """Cells copied from a spreadsheet have a tab between them."""
    text = "id\tphone\tname\n7\t(415) 680-7863\tAna\n12\t(212) 479-1680\tBen\n"

    assert [span[3] for span in pii_engine.detect_spans(text)] == ["(415) 680-7863", "(212) 479-1680"]
    patch = "".join("+" + line for line in text.splitlines(True))
    assert [span[3] for span in pii_engine.detect_spans(patch)] == ["(415) 680-7863", "(212) 479-1680"]
    for whole in ("(415)\n680-7863", "call (415)\t680-7863"):
        assert [span[3] for span in pii_engine.detect_spans(whole)] == [whole.removeprefix("call ")]
    assert pii_engine.detect_spans("[site](http://localhost:3000)\n2025-12-09 10:02:03 INFO ready\n") == []
