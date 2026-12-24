"""A synthetic stand-in for a phone number is written the way the caller wrote the number.

It used to be drawn in a random form ("701.282.1611x5219"). A model tidied that form, and a
changed stand-in is not restored: the reader saw a wrong number that looked real. Each test at
the HTTP boundary sends a request through the proxy to a stub provider and reads what the
provider received and what the client got back.
"""

from __future__ import annotations

import json
import random
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import vault as vault_module
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import COUNTRY_CODE, Vault

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
client = TestClient(app)

# The number, and what its stand-in must look like with PHONE_STAND_IN_KEEPS_PREFIX=true.
NUMBERS = [
    ("(415) 555-0132", r"\([2-9]\d\d\) [2-9]\d\d-\d{4}"),
    ("415-555-0132", r"[2-9]\d\d-[2-9]\d\d-\d{4}"),
    ("646.555.0173", r"[2-9]\d\d\.[2-9]\d\d\.\d{4}"),
    ("+1 415-555-0132", r"\+1 [2-9]\d\d-[2-9]\d\d-\d{4}"),
    ("+1 (303) 555-0111", r"\+1 \([2-9]\d\d\) [2-9]\d\d-\d{4}"),
    ("1-800-555-0199", r"1-[2-9]\d\d-[2-9]\d\d-\d{4}"),
    ("+14155550132", r"\+1[2-9]\d\d[2-9]\d{6}"),
    ("555-0132", r"[2-9]\d\d-\d{4}"),
    ("+49 30 445137", r"\+49 [1-9]\d \d{6}"),
    ("+44 20 7946 0958", r"\+44 [1-9]\d \d{4} \d{4}"),
    ("+44 (0)20 7946 0958", r"\+44 \(0\)[1-9]\d \d{4} \d{4}"),
    ("07700 900123", r"07[1-9]\d\d \d{6}"),
    ("020 7946 0958", r"0[1-9]\d \d{4} \d{4}"),
    ("+33 1 42 68 53 07", r"\+33 [1-9] \d\d \d\d \d\d \d\d"),
    ("+353 87 123 4567", r"\+353 [1-9]\d \d{3} \d{4}"),
    ("+49 151 5021 1750", r"\+49 [1-9]\d\d \d{4} \d{4}"),
    ("+31 6 7678 3666", r"\+31 [1-9] \d{4} \d{4}"),
    ("+91 98765 43210", r"\+91 [1-9]\d{4} \d{5}"),
]


@pytest.fixture(autouse=True)
def synthetic(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", True)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "PHONE_STAND_IN_KEEPS_PREFIX", False)


@pytest.fixture(params=[False, True], ids=["all digits drawn", "prefix kept"])
def keeps(request, monkeypatch):
    monkeypatch.setattr(settings, "PHONE_STAND_IN_KEEPS_PREFIX", request.param)
    return request.param


def _post(messages, httpx_mock, session: str, stream: bool = False):
    """The last message as the provider received it, and the reply the client got: the stub echoes
    that message, one character per event when streamed."""

    def callback(request: httpx.Request) -> httpx.Response:
        received = json.loads(request.content)["messages"][-1]["content"]
        if not stream:
            message = {"role": "assistant", "content": received}
            return httpx.Response(200, json={"choices": [{"index": 0, "message": message}]})
        events = "".join("data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": c}}]}) + "\n\n" for c in received)
        return httpx.Response(200, content=(events + "data: [DONE]\n\n").encode(), headers={"content-type": "text/event-stream"})

    httpx_mock.add_callback(callback, method="POST", url=OPENAI_CHAT)
    if isinstance(messages, str):
        messages = [{"role": "user", "content": messages}]
    body = {"model": "gpt-4o", "messages": messages, "stream": stream}
    response = client.post("/v1/chat/completions", headers={**BYOK, "X-Session-ID": session}, json=body)
    assert response.status_code == 200, response.text
    received = [m["content"] for m in json.loads(httpx_mock.get_requests()[-1].content)["messages"]]
    if not stream:
        return received, response.json()["choices"][0]["message"]["content"]
    events = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]
    return received, "".join((c.get("delta") or {}).get("content") or "" for e in events for c in e.get("choices", []))


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("number,form", NUMBERS, ids=[n for n, _ in NUMBERS])
def test_the_stand_in_has_the_form_of_the_number_and_comes_back(number, form, stream, keeps, httpx_mock):
    text = f"Please call me at {number} tomorrow."
    (sent,), got = _post(text, httpx_mock, f"phone-form-{stream}-{keeps}", stream)

    stand_in = re.fullmatch(r"Please call me at (.+) tomorrow\.", sent)
    assert stand_in and _form(stand_in[1]) == _form(number) and stand_in[1] != number, sent
    assert not keeps or re.fullmatch(form, stand_in[1]), sent
    assert got == text


def _form(number: str) -> str:
    return re.sub(r"[0-9]", "9", number)


def _start(number: str):
    """The country code and the first national digit that is no trunk 0. All the codes of NUMBERS
    are written as the first group."""
    code = re.match(r"\+(1(?=4155550132)|[0-9]+)|1(?=-)", number)
    rest = re.sub(r"[^0-9]", "", number[code.end() :] if code else number)
    return re.sub(r"[^0-9]", "", code[0]) if code else "", rest.lstrip("0")[0]


@pytest.mark.parametrize("number", [n for n, _ in NUMBERS])
def test_no_digit_of_the_number_stays_by_default(number, httpx_mock):
    """Over many sessions the provider sees other country codes and other first digits, and the
    detector finds each stand-in as one phone number."""
    codes, firsts = set(), set()
    code, first = _start(number)
    length = len(code)
    for index in range(60):
        stand_in = Vault(session_id=f"drawn-{index}", synthetic=True).get_or_create_token(number, "PHONE")
        assert _form(stand_in) == _form(number)
        text = f"Please call me at {stand_in} tomorrow."
        assert [(t, text[a:b]) for a, b, t in _spans(text)] == [("PHONE", stand_in)]
        drawn = re.sub(r"[^0-9]", "", stand_in)
        assert not length or COUNTRY_CODE.fullmatch(drawn[:length]), stand_in
        codes.add(drawn[:length])
        firsts.add(drawn[length:].lstrip("0")[0])
    if length:
        # There are only two codes of one digit, 1 and 7.
        assert codes == {"1", "7"} if length == 1 else len(codes) > 10
    if number.startswith("07"):
        assert firsts == {"7"}  # every number of five and six digits gets 07, see the next test
    else:
        assert len(firsts) > 4 and firsts - {first}


def test_two_numbers_written_alike_get_stand_ins_from_the_same_draw():
    """The stand-in depends on how a number is written and on the secret seed, not on its digits."""
    for one, other in (("+49 30 445137", "+33 81 902264"), ("07700 900123", "01632 960987"), ("+14155550132", "+74951234567"),
                       ("+44 (0)20 7946 0958", "+39 (0)55 1234 5678"), ("020 7946 0958", "093 1111 2222")):
        for seed in range(50):
            drawn = vault_module._same_phone(one, seed)
            assert drawn and drawn == vault_module._same_phone(other, seed)


@pytest.mark.parametrize("number", ["+1 415-555-0132", "+49 30 445137", "+33 1 42 68 53 07", "+44 20 7946 0958"])
def test_the_provider_sees_another_country_in_some_sessions(number, httpx_mock):
    seen = set()
    for index in range(20):
        (sent,), got = _post(f"Call me at {number}.", httpx_mock, f"phone-country-{index}")
        assert got == f"Call me at {number}."
        seen.add(re.search(r"\+([0-9]+)", sent)[1])
    assert len(seen) > 1


@pytest.mark.parametrize("number", ["415-555-2671x204", "(415) 555-2671 ext. 204", "+44 20 7946 0958 ext 12"])
def test_a_number_with_an_extension_gets_a_stand_in_without_one(number, httpx_mock):
    text = f"Please call me at {number} tomorrow."
    (sent,), got = _post(text, httpx_mock, "phone-extension")

    base = re.split(r" ?(?:x|ext)", number)[0]
    assert re.sub(r"\d", "9", sent) == re.sub(r"\d", "9", text.replace(number, base)), sent
    assert got == text


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("number", [n for n, _ in NUMBERS])
def test_a_number_in_brackets_keeps_them_and_comes_back(number, stream, keeps, httpx_mock):
    text = f"Please call me ({number}) tomorrow, or phone {number}."
    (sent,), got = _post(text, httpx_mock, f"phone-brackets-{stream}-{keeps}", stream)

    assert _form(sent) == _form(text) and number not in sent, sent
    stand_ins = re.fullmatch(r"Please call me \((.+)\) tomorrow, or phone (.+)\.", sent)
    assert stand_ins and stand_ins[1] == stand_ins[2]
    assert got == text


def test_half_a_pair_of_brackets_is_left_out_of_the_stand_in():
    """Outside text the detector can take one of the two brackets around a number. A model that
    writes the number elsewhere leaves the bracket out, so the stand-in must not hold it."""
    for number, whole in (("(212-555-0187", "212-555-0187"), ("212-555-0187)", "212-555-0187"), ("+49 (30) 445137)", "+49 (30) 445137")):
        assert _form(Vault(session_id="half", synthetic=True).get_or_create_token(number, "PHONE")) == _form(whole)


def _spans(text: str):
    return [(s[0], s[1], s[2]) for s in pii_engine.detect_spans(text)]


def _vault(session: str):
    from llm_shield_proxy.api import main

    for key, vault in main.vault_store._sessions.items():
        if session in str(key):
            return vault[0] if isinstance(vault, tuple) else vault
    raise AssertionError("no such session")


def test_a_chat_of_several_turns_keeps_one_stand_in_and_the_detector_finds_it(httpx_mock):
    first = "Call me at +1 415-555-0132 or 07700 900123."
    (sent,), got = _post(first, httpx_mock, "phone-turns")
    turns = [{"role": "user", "content": first}, {"role": "assistant", "content": got}, {"role": "user", "content": "Is +1 415-555-0132 mine?"}]
    received, _ = _post(turns, httpx_mock, "phone-turns")

    stand_ins = re.fullmatch(r"Call me at (.+) or (.+)\.", sent)
    assert stand_ins and received == [sent, sent, f"Is {stand_ins[1]} mine?"]
    # A client that kept the provider's text sends the stand-in: it is found and replaced whole.
    for stand_in in stand_ins.groups():
        (again,), _ = _post(f"Call me at {stand_in} please.", httpx_mock, "phone-turns")
        assert stand_in not in again and re.sub(r"\d", "9", again) == re.sub(r"\d", "9", f"Call me at {stand_in} please.")


def test_the_same_key_and_number_give_the_same_stand_in_and_every_number_its_own():
    numbers = [f"(415) 555-{n:04d}" for n in range(3000)]
    first, second = Vault(session_id="one", synthetic=True), Vault(session_id="one", synthetic=True)
    stand_ins = [first.get_or_create_token(n, "PHONE") for n in numbers]

    assert stand_ins == [second.get_or_create_token(n, "PHONE") for n in numbers]
    assert len(set(stand_ins)) == len(numbers) and not set(stand_ins) & set(numbers)


def test_two_zeros_before_a_country_code_stay_and_no_number_ends_in_a_tag(keeps):
    """The zeros and a kept code are not a part of the number that makes a stand-in unusable."""
    vault = Vault(session_id="zeros", synthetic=True)
    for index in range(1000):
        for form in (f"0049 151 {index:08d}", f"00353 87 123 {index:04d}", f"+353 (0)87 123 {index:04d}"):
            stand_in = vault.get_or_create_token(form, "PHONE")
            assert re.sub(r"\d", "9", stand_in) == re.sub(r"\d", "9", form) and stand_in != form
            assert stand_in[:4] == form[:4] if keeps else stand_in.startswith("00") == form.startswith("00")


def test_no_stand_in_is_an_emergency_or_service_number(keeps):
    rng = random.Random(5)
    vault = Vault(session_id="reserved", synthetic=True)
    for form in ("(###) ###-####", "+1 ### ### ####", "###-####", "+49 ### ######", "0## ### ####", "49 15# ########"):
        for _ in range(1000):
            number = "".join(str(rng.randrange(2, 9)) if c == "#" else c for c in form)
            stand_in = vault.get_or_create_token(number, "PHONE")
            assert not re.search(r"(?<!\d)(?:[2-9]11|112|999|555)(?!\d)", stand_in), (number, stand_in)


def test_a_phone_type_of_another_detector_gets_a_plain_number(keeps):
    vault = Vault(session_id="custom", synthetic=True)
    for index in range(500):
        stand_in = vault.get_or_create_token(f"desk {index}", "DESK_PHONE")
        assert re.fullmatch(r"[2-9]\d\d-[2-9]\d\d-\d{4}", stand_in), stand_in
        text = f"call {stand_in} now"
        assert [(t, text[a:b]) for a, b, t in _spans(text)] == [("PHONE", stand_in)]


def test_a_number_with_no_sign_of_a_phone_is_drawn_as_before():
    for seed in range(200):
        for number in ("20250304.7", "1733990400", "2025 0304 1177", "1234567"):
            assert vault_module._stand_in(None, "PHONE", seed, number) == vault_module._same_shape(number, seed, "digits")
