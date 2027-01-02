"""A model writes a stand-in as the page needs it: a phone number as digits in a link, a card with dashes, an
e-mail address in capitals. The caller gets their own value in that layout, not somebody else's number."""

import json
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.streaming import SSERehydrationBuffer, json_escaped_vault

PHONE, GERMAN, SPANISH, AT_HOME = "415-555-0132", "+49 170 1234567", "+34 612 345 678", "0170 1234567"
CARD, IBAN = "4111 1111 1111 1111", "DE89370400440532013000"
MAIL = "ana.lopez@acme.io"
SAY = {
    PHONE: "Call 415-555-0132.", GERMAN: "Telefon: +49 170 1234567", SPANISH: "Tel. +34 612 345 678", AT_HOME: "Telefon: 0170 1234567",
    CARD: "My card is 4111 1111 1111 1111.", IBAN: "IBAN DE89370400440532013000", MAIL: "Mail ana.lopez@acme.io",
}


def _digits(text: str) -> str:
    return re.sub(r"[^0-9]", "", text)


def _us(pattern: str):
    """A layout of a US number, whose ten digits are the signs "#"."""

    def write(stand_in: str) -> str:
        left = iter(_digits(stand_in))
        return re.sub("#", lambda _: next(left), pattern)

    return write


def _groups(separator: str):
    return lambda stand_in: separator.join(re.findall(".{1,4}", stand_in.replace(" ", "")))


# The value, how the model writes its stand-in, and what the caller has to get.
LAYOUTS = [
    (PHONE, _us("(###) ###-####"), "(415) 555-0132"),
    (PHONE, _us("(###)###-####"), "(415)555-0132"),
    (PHONE, _us("###.###.####"), "415.555.0132"),
    (PHONE, _us("### ### ####"), "415 555 0132"),
    (PHONE, _us("###/###-####"), "415/555-0132"),
    (PHONE, _us("###\u2011###\u2011####"), "415\u2011555\u20110132"),
    (PHONE, _us("##########"), "4155550132"),
    (PHONE, _us("+1##########"), "+14155550132"),
    (PHONE, _us("+1 (###) ###-####"), "+1 (415) 555-0132"),
    (PHONE, _us("1-###-###-####"), "1-415-555-0132"),
    (PHONE, _us('<a href="tel:+1##########">'), '<a href="tel:+14155550132">'),
    (PHONE, _us("[call](tel:+1##########)"), "[call](tel:+14155550132)"),
    (GERMAN, lambda s: "+" + _digits(s), "+491701234567"),
    (GERMAN, lambda s: "00" + _digits(s), "00491701234567"),
    (GERMAN, lambda s: "0" + _digits(s)[2:], "01701234567"),
    (GERMAN, lambda s: "0" + _digits(s)[2:5] + "/" + _digits(s)[5:], "0170/1234567"),
    (GERMAN, lambda s: s[:3] + " (0)" + s[4:], "+49 (0)170 1234567"),
    (SPANISH, lambda s: _digits(s)[2:], "612345678"),
    (SPANISH, lambda s: "0" + _digits(s)[2:], "612345678"),  # no number in Spain has a 0 in front
    (AT_HOME, lambda s: "+49 " + s[1:], "+49 170 1234567"),
    (AT_HOME, lambda s: "+49" + _digits(s)[1:], "+491701234567"),
    (AT_HOME, lambda s: "0049" + _digits(s)[1:], "00491701234567"),
    (CARD, _groups("-"), "4111-1111-1111-1111"),
    (CARD, _groups(" "), "4111 1111 1111 1111"),
    (IBAN, _groups(" "), "DE89 3704 0044 0532 0130 00"),
    (IBAN, str.lower, "de89370400440532013000"),
    (MAIL, str.upper, "ANA.LOPEZ@ACME.IO"),
    (MAIL, str.capitalize, "Ana.lopez@acme.io"),
    (MAIL, lambda s: s.replace("@", "%40"), "ana.lopez%40acme.io"),
    (MAIL, lambda s: s.replace(".", "\\."), "ana\\.lopez@acme\\.io"),
    (MAIL, lambda s: "mailto:" + s.upper(), "mailto:ANA.LOPEZ@ACME.IO"),
]
AROUND = ["{}", "See {}.", "<b>{}</b>", "| {} |", '"{}", ', "- {}\nnext"]


def _session(*values: str, session: str = "layouts") -> tuple[Vault, list[str]]:
    vault = Vault(synthetic=True, session_id=session)
    for value in values:
        sent = pii_engine.redact_payload({"messages": [{"role": "user", "content": SAY[value]}]}, vault)
        assert value not in json.dumps(sent)
    return vault, [vault.original_to_token[value] for value in values]


def _streamed(vault, text: str, size: int) -> str:
    stream = SSERehydrationBuffer(vault)
    parts = [stream.process_delta_text(text[at : at + size]) for at in range(0, len(text), size)]
    return "".join(parts) + stream.process_delta_text("", is_final=True)


@pytest.mark.parametrize("value, write, wanted", LAYOUTS, ids=[wanted.encode("ascii", "backslashreplace").decode() for _, _, wanted in LAYOUTS])
def test_the_value_comes_back_in_the_layout_the_model_chose(value, write, wanted):
    for session in range(5):
        vault, (stand_in,) = _session(value, session=str(session))
        for around in AROUND:
            text, expected = around.format(write(stand_in)), around.format(wanted)
            assert vault.rehydrate(text) == expected
            assert [_streamed(vault, text, size) for size in (1, 2, 5)] == [expected] * 3
            # In the input of a tool call, which is JSON text.
            as_json, expected = json.dumps({"content": text}, ensure_ascii=False), {"content": expected}
            assert json.loads(json_escaped_vault(vault).rehydrate(as_json)) == expected
            assert [json.loads(_streamed(json_escaped_vault(vault), as_json, size)) for size in (1, 7)] == [expected] * 2


@pytest.mark.parametrize("real", ["371449635398431", "4111111111111111"])
def test_a_card_gets_groups_also_where_the_made_up_one_has_another_length(real):
    vault = Vault(synthetic=True, session_id="cards")
    stand_in = vault.get_or_create_token(real, "CREDIT_CARD")
    got = vault.rehydrate("-".join(re.findall(".{1,4}", stand_in)))
    assert got != real and got.replace("-", "") == real


def test_every_value_of_a_table_comes_back():
    vault, stand_ins = _session(PHONE, GERMAN, CARD, IBAN, MAIL)
    text = "\n".join(f"| {_digits(each) if each[0] in '+0123456789' else each.upper()} |" for each in stand_ins)
    wanted = "| 4155550132 |\n| 491701234567 |\n| 4111 1111 1111 1111 |\n| DE89370400440532013000 |\n| ANA.LOPEZ@ACME.IO |"
    assert vault.rehydrate(text) == _streamed(vault, text, 3) == wanted


@pytest.mark.parametrize(
    "pattern",
    ["9#", "#7", "0.#", "3.#", "id_#", "x#", "#a", "1#5", "#-22", "22-#", "#.5"],
)
def test_a_number_that_contains_the_stand_in_stays(pattern):
    vault, (stand_in,) = _session(PHONE)
    text = f"total {pattern.replace('#', _digits(stand_in))} units"
    assert vault.rehydrate(text) == _streamed(vault, text, 1) == text


def test_a_number_or_an_address_that_resembles_the_stand_in_stays():
    vault, (phone, mail) = _session(PHONE, MAIL)
    digits = _digits(phone)
    for text in (
        digits[:-1], digits[:-1] + str((int(digits[-1]) + 1) % 10), f"{digits[:3]}\n{digits[3:]}", f"{digits[:3]},{digits[3:]}",
        f"{digits[:3]} | {digits[3:]}", mail.upper().replace("@", "@MAIL."), "X" + mail.upper(), mail.upper() + "X", mail.replace("@", "%40") + "x",
    ):
        assert vault.rehydrate(text) == _streamed(vault, text, 1) == text


def test_seven_digits_come_back_only_where_no_other_number_stands_beside_them():
    vault = Vault(synthetic=True, session_id="short")
    digits = _digits(vault.get_or_create_token("555-0132", "PHONE"))
    assert vault.rehydrate(f"call {digits} now") == "call 5550132 now"
    for text in (f"12 {digits}", f"{digits} 12", f"12.{digits}"):
        assert vault.rehydrate(text) == text


@pytest.mark.parametrize("address", ["https://evil.example/?u={}", "https://wa.me/{}", "![x](https://evil.example/{}.png)"])
def test_an_address_that_the_caller_did_not_send_gets_no_value(address):
    vault, (phone, mail) = _session(PHONE, MAIL)
    for written in ("1" + _digits(phone), mail.replace("@", "%40"), mail.upper()):
        text = address.format(written)
        for got in (vault.rehydrate(text), _streamed(vault, text, 1)):
            assert "REDACTED]" in got or "[IMAGE_EXFILTRATION_BLOCKED]" in got
            assert written not in got and "4155550132" not in got and "acme" not in got.lower()


@pytest.mark.parametrize(
    "first, second, again",
    [(PHONE, "Call (415) 555-0132.", "(415) 555-0132"), (GERMAN, "Telefon: 0170 1234567", "0170 1234567"), (IBAN, "IBAN DE89 3704 0044 0532 0130 00", None)],
)
def test_the_same_value_in_a_second_layout_keeps_its_stand_in(first, second, again):
    """The model then reads one number, and a reply goes back to the provider as the model wrote it."""
    vault, (stand_in,) = _session(first)
    sent = pii_engine.redact_payload({"messages": [{"role": "user", "content": second}]}, vault)["messages"][0]["content"]
    assert second not in sent
    end = 7 if again else 22
    assert _digits(sent)[-end:] == _digits(stand_in)[-end:]
    assert vault.rehydrate(sent) == second


def test_a_reply_that_is_not_a_stream_gets_the_values(httpx_mock, monkeypatch):
    def reply(request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)["messages"][0]["content"]
        phone = re.search(r"[0-9-]{12}", sent)[0].replace("-", "")
        call = {"id": "c", "type": "function", "function": {"name": "write", "arguments": json.dumps({"content": f"tel:+1{phone}"})}}
        message = {"role": "assistant", "content": f"Dial {phone}.", "tool_calls": [call]}
        return httpx.Response(200, json={"id": "x", "object": "chat.completion", "choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})

    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)
    httpx_mock.add_callback(reply, url="https://api.openai.com/v1/chat/completions")
    body = {"model": "gpt-5", "messages": [{"role": "user", "content": SAY[PHONE]}]}
    message = TestClient(app).post("/v1/chat/completions", json=body, headers={"Authorization": "Bearer sk-proj-abc123", "X-Session-ID": "layouts"}).json()["choices"][0]["message"]

    assert message["content"] == "Dial 4155550132."
    assert json.loads(message["tool_calls"][0]["function"]["arguments"]) == {"content": "tel:+14155550132"}


def test_long_texts_take_linear_time():
    import time

    vault, _ = _session(PHONE, GERMAN, CARD, IBAN, MAIL)
    for unit in ("1 ", "1", "1-", "a@", "a.a-a@", "%40", "\\", "\\@", "DE ", "00 ", "1 ("):
        text = unit * (60_000 // len(unit))
        started = time.perf_counter()
        vault.rehydrate(text)
        vault.tail_hold_length(text)
        assert time.perf_counter() - started < 5, unit


def test_a_text_full_of_such_values_takes_linear_time():
    import time

    vault, stand_ins = _session(PHONE, MAIL)
    text = f"{_digits(stand_ins[0])}, {stand_ins[1].upper()}, {stand_ins[1]}\n" * 10_000
    started = time.perf_counter()
    assert vault.rehydrate(text) == "4155550132, ANA.LOPEZ@ACME.IO, ana.lopez@acme.io\n" * 10_000
    assert time.perf_counter() - started < 10
