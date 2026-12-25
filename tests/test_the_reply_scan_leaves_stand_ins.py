"""The reply scan (ENABLE_RESPONSE_PII_REDACTION) never redacts a stand-in of the caller.

A detector can read more than the stand-in ("<phone> 24 hours", "CUSTOMER_IBAN=<iban>") or less
("+49 30 1234567" is two numbers to it). The caller's value came back as a marker then. The scan
now finds the stand-ins by position first, and the detectors do not see them. What the model wrote
itself is redacted as before, also right beside a stand-in.
"""

from __future__ import annotations

import json
import random
import re
from types import SimpleNamespace

import httpx
import pytest

from llm_shield_proxy.api import main as proxy_main
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.crypto_vault import StatelessCryptoVault
from llm_shield_proxy.engines.pii_engine import TIER3_NER_ENTITIES, pii_engine
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming import reply_scan, streaming
from llm_shield_proxy.streaming.reply_scan import ReplyScan
from llm_shield_proxy.streaming.streaming import (
    SSERehydrationBuffer,
    _redact_across_join,
    json_escaped_vault,
    redact_model_originated_text,
)

VALUES = {
    "phone": ("PHONE", "+49 30 1234567"),
    "US phone": ("PHONE", "415-555-0132"),
    "German IBAN": ("IBAN", "DE89370400440532013000"),
    "British IBAN": ("IBAN", "GB29NWBK60161331926819"),
    "Dutch IBAN": ("IBAN", "NL91ABNA0417164300"),
    "Maltese IBAN": ("IBAN", "MT84MALT011000012345MTLCAST001S"),
    "card": ("CREDIT_CARD", "4111 1111 1111 1111"),
    "SSN": ("SSN", "219-09-9999"),
    "IP address": ("IP_ADDRESS", "203.0.113.77"),
    "email": ("EMAIL", "anna.berg@firma.example"),
    "password": ("PASSWORD", "Tr0ub4dor&3x"),
}
FORMS = [
    "I will call {} tomorrow.",
    "Pay {} 500 EUR",
    "{} 24 hours before",
    "{} 2025-01-31",
    "{}, 24/7",
    "1. {} 2. x",
    "({})",
    "|{}|",
    "KEY={}",
    "IBAN={}",
    "CUSTOMER_IBAN={}",
    "API_TOKEN={}",
    "password: {}",
    '{{"iban":"{}"}}',
    "iban={}&amount=5",
]
STREAMED_FORMS = [
    "I will call {} tomorrow, before the meeting with the whole team starts at the office, and then write.",
    "Pay {} 500 EUR by the end of the month, please, and send me the receipt when that is done.",
    "# the settings\nCUSTOMER_IBAN={}\nREGION=west\n\nKeep this file out of the repository, and tell the team.",
    "Two times, {} and {}, so that the second one is read as well, a little later in the same reply.",
]
# A name is not written as the value of a setting.
CASES = [(kind, form) for kind in VALUES for form in STREAMED_FORMS] + [
    ("name", form) for form in STREAMED_FORMS if "CUSTOMER_IBAN" not in form
]
VALUES["name"] = ("PERSON", "Anna Berg")
MODEL_PHONE = "415-555-0188"
MODEL_IBAN = "FR1420041010050500013M02606"


@pytest.fixture(autouse=True)
def _scan_on(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)


def _whole(text: str, vault) -> str:
    return vault.rehydrate(redact_model_originated_text(text, vault))


def _streamed(chunks, vault) -> str:
    buffer = SSERehydrationBuffer(vault)
    return "".join(map(buffer.process_delta_text, chunks)) + buffer.process_delta_text("", is_final=True)


def _splits(text: str, mixed: int = 20):
    """Every split in two, equal sizes, one provider token per event, and random splits."""
    for at in range(1, len(text)):
        yield [text[:at], text[at:]]
    for size in (1, 2, 3, 4, 7, 20, 64):
        yield [text[i : i + size] for i in range(0, len(text), size)]
    yield re.findall(r"\s?[A-Za-z]{1,6}|\s?\d{1,3}|\s|[^\sA-Za-z\d]", text)
    rng = random.Random(7)
    for _ in range(mixed):
        cuts = [0, *sorted(rng.sample(range(1, len(text)), 8)), len(text)]
        yield [text[a:b] for a, b in zip(cuts, cuts[1:])]


@pytest.mark.parametrize("kind", [kind for kind in VALUES if kind != "name"])
def test_the_callers_value_comes_back_however_the_model_writes_it(kind):
    entity_type, value = VALUES[kind]
    lost = []
    for session in range(20):
        vault = Vault(session_id=str(session))
        stand_in = vault.get_or_create_token(value, entity_type)
        for form in FORMS:
            expected = form.format(value)
            text = form.format(stand_in)
            if _whole(text, vault) != expected or _streamed(text, vault) != expected:
                lost.append(form)
    assert lost == []


@pytest.mark.parametrize("kind, form", CASES)
def test_every_split_of_a_streamed_reply_restores_the_callers_value(kind, form):
    entity_type, value = VALUES[kind]
    for session in range(3):
        vault = Vault(session_id=str(session))
        text = form.replace("{}", vault.get_or_create_token(value, entity_type))
        expected = form.replace("{}", value)
        assert _whole(text, vault) == expected
        assert [chunks for chunks in _splits(text) if _streamed(chunks, vault) != expected] == []


@pytest.mark.parametrize("form", STREAMED_FORMS)
@pytest.mark.parametrize("value", ["anna.berg@firma.example", "a longer value, " * 12 + "with an end"])
def test_a_stateless_token_is_restored_in_every_split(value, form):
    vault = StatelessCryptoVault()
    text = form.replace("{}", vault.get_or_create_token(value, "EMAIL"))
    expected = form.replace("{}", value)
    assert _whole(text, vault) == expected
    assert [chunks for chunks in _splits(text) if _streamed(chunks, vault) != expected] == []


def test_a_stateless_token_that_is_not_the_callers_stays_the_models_text():
    vault, other = StatelessCryptoVault(), StatelessCryptoVault()
    foreign = other.get_or_create_token("anna.berg@firma.example", "EMAIL")
    own = vault.get_or_create_token("kim@firma.example", "EMAIL")
    assert vault.stand_ins_in(f"{foreign} {own}") == [(len(foreign) + 1, len(foreign) + 1 + len(own))]
    out = _whole(f"See {foreign} and {own}.", vault)
    assert out == "See [[SECRET_KEY_REDACTED]] and kim@firma.example."


@pytest.mark.parametrize(
    "reply, expected",
    [
        ("Call {own} or " + MODEL_PHONE + " today.", "Call {value} or [PHONE_REDACTED] today."),
        ("Call " + MODEL_PHONE + " or {own} today.", "Call [PHONE_REDACTED] or {value} today."),
        ("From {own} to " + MODEL_IBAN + ".", "From {value} to [IBAN_REDACTED]."),
        ("From {own}," + MODEL_IBAN + ".", "From {value},[IBAN_REDACTED]."),
        ("{own} 4242 4242 4242 4242", "{value} [CREDIT_CARD_REDACTED]"),
    ],
)
@pytest.mark.parametrize("kind", ["phone", "British IBAN", "card", "email"])
def test_what_the_model_wrote_beside_a_stand_in_is_redacted(kind, reply, expected):
    entity_type, value = VALUES[kind]
    for session in range(5):
        vault = Vault(session_id=str(session))
        text = reply.format(own=vault.get_or_create_token(value, entity_type))
        want = expected.format(value=value)
        assert _whole(text, vault) == want
        assert [chunks for chunks in _splits(text) if _streamed(chunks, vault) != want] == []


@pytest.mark.parametrize(
    "reply",
    [
        "DB_PASSWORD=hunter2pass,API_KEY={}",
        "aws lambda update-function-configuration --environment Variables={{DB_PASSWORD=hunter2pass,API_KEY={}}}",
        "password: hunter2pass={}",
        "secret=hunter2pass|KEY={}",
        "DB_PASSWORD=hunter2pass/{}",
    ],
)
@pytest.mark.parametrize(
    "entity_type, value",
    [("IBAN", "GB29NWBK60161331926819"), ("GITHUB_PAT", "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5")],
)
def test_a_password_the_model_wrote_before_a_stand_in_is_redacted(entity_type, value, reply):
    for session in range(5):
        vault = Vault(session_id=str(session))
        out = _whole(reply.format(vault.get_or_create_token(value, entity_type)), vault)
        assert "hunter2pass" not in out
        assert value in out
    vault = StatelessCryptoVault()
    out = _whole(reply.format(vault.get_or_create_token(value, entity_type)), vault)
    assert "hunter2pass" not in out
    assert value in out


# A detector can need the text beside a value: the host after "@", or the label before it.
@pytest.mark.parametrize("stateless", [False, True])
@pytest.mark.parametrize(
    "reply, expected",
    [
        ("DATABASE_URL=postgres://app:hunter2pass@{}:5432/db", "DATABASE_URL=postgres://app:[PASSWORD_REDACTED]@{}:5432/db"),
        ("DB_HOST={}\nDB_PASSWORD=hunter2pass", "DB_HOST={}\nDB_PASSWORD=[PASSWORD_REDACTED]"),
        ("DB_PASSWORD=hunter2pass\nDB_HOST={}", "DB_PASSWORD=[PASSWORD_REDACTED]\nDB_HOST={}"),
        ("mysql -h {} --password=hunter2pass", "mysql -h {} --password=[PASSWORD_REDACTED]"),
        ("Server {},kim4821@northwind.io", "Server {},[EMAIL_REDACTED]"),
        ("Server {} 198.51.100.23", "Server {} [IP_ADDRESS_REDACTED]"),
    ],
)
def test_a_value_found_by_the_text_beside_it_is_redacted_next_to_a_stand_in(reply, expected, stateless):
    end = "\nThen start the service again and look at the log, and tell the team when it is up and running."
    want = (expected + end).format("203.0.113.77")
    for session in range(3):
        vault = StatelessCryptoVault() if stateless else Vault(session_id=str(session))
        text = (reply + end).format(vault.get_or_create_token("203.0.113.77", "IP_ADDRESS"))
        assert _whole(text, vault) == want
        streamed = [_streamed(chunks, vault) for chunks in _splits(text)]
        assert [out for out in streamed if "203.0.113.77" not in out] == []
        if "@{}" not in reply or not stateless:
            # An encrypted token fills the window, so a stream reads "user:password@" without it.
            assert set(streamed) == {want}


# A stand-in made of letters can look like a word. The kind the vault recorded says that it is none.
LETTERS = {"hex": "deadbeefcafefeed", "capital hex": "DEADBEEF", "base32": "mzxwqytbojsqkpnv"}


@pytest.mark.parametrize("reply", ["DB_PASSWORD=hunter2pass,API_KEY={}", "password: hunter2pass/{}"])
@pytest.mark.parametrize("letters", LETTERS)
def test_a_stand_in_of_letters_is_hidden_from_the_detectors_whatever_its_kind(letters, reply):
    value = LETTERS[letters]
    text = reply + "\nThen start the service again and look at the log, and tell the team when it is up and running."
    lost = []
    for kind in sorted({*pii_engine.entity_types, "CUSTOMER_REFERENCE"} - {"PERSON"}):
        for synthetic in (True, False):
            vault = Vault(session_id="s", synthetic=synthetic)
            own = vault.get_or_create_token(value, kind)
            want = text.replace("hunter2pass", "[PASSWORD_REDACTED]").format(value)
            want = want.replace("],", "]").replace("]/", "]").replace("API_KEY=", "")
            if _whole(text.format(own), vault) != want:
                lost.append((kind, own))
    assert lost == []


@pytest.mark.parametrize("value", [LETTERS["hex"], LETTERS["capital hex"]])
def test_every_split_restores_a_key_of_letters_only(value):
    vault = Vault(session_id="s")
    own = vault.get_or_create_token(value, "SECRET_KEY")
    assert own.isalpha()
    text = f"DB_PASSWORD=hunter2pass,API_KEY={own}\nThen start the service again, and tell the team when it is up."
    want = _whole(text, vault)
    assert value in want and "hunter2pass" not in want
    assert [chunks for chunks in _splits(text) if _streamed(chunks, vault) != want] == []


def test_a_key_of_letters_only_inside_a_longer_word_is_not_a_stand_in():
    """Glued to other letters or digits it is not restored with the scan off either."""
    vault = Vault(session_id="s")
    own = vault.get_or_create_token(LETTERS["hex"], "SECRET_KEY")
    text = f"Here is your key: sk_live_{own}1234abcd for the API."
    assert vault.rehydrate(text) == text
    assert _whole(text, vault) == "Here is your key: [AWS_API_KEY_REDACTED] for the API."


@pytest.mark.parametrize("own", ["DeAdBeEfCaFeFeEd", "cafebeadfeed", "QZXWRTMKBVDHJNPC", "mzxwqytbojsqkpnv", "Kimberly"])
def test_without_kinds_every_stand_in_is_hidden_and_restored(own):
    """1.7.3 stored a session in Redis without them. The look of a stand-in decides nothing."""
    vault = Vault(session_id="s")
    vault.load_state({"token_to_original": {own: "the caller's value"}, "max_token_length": len(own)})
    end = "\nThen start the service again and look at the log, and tell the team when it is up and running."
    text = f"DB_PASSWORD=hunter2pass,API_KEY={own}{end}"
    want = f"DB_PASSWORD=[PASSWORD_REDACTED]the caller's value{end}"
    assert _whole(text, vault) == want
    assert [chunks for chunks in _splits(text) if _streamed(chunks, vault) != want] == []


def test_the_engine_gives_names_no_other_kind():
    assert reply_scan._WORD_KINDS == TIER3_NER_ENTITIES


@pytest.mark.parametrize(
    "kind", ["PERSON", "USERNAME", "HOSTNAME", "FULL_NAME_KEY", "DOMAIN_NAME", "LOCATION", "LOCATION_KEY"]
)
def test_a_tag_or_a_custom_kind_is_not_a_word_whatever_it_is_called(kind):
    """A tag is no word ("PERSON" here), and only the engine's own kind for a name is one."""
    text = "DB_PASSWORD=hunter2pass,OWNER={}\nThen start the service again, and tell the team when it is up and running."
    vault = Vault(session_id="s", synthetic=kind != "PERSON")
    own = vault.get_or_create_token("Zorro", kind)
    want = text.replace("hunter2pass,OWNER=", "[PASSWORD_REDACTED]").format("Zorro")
    assert _whole(text.format(own), vault) == want
    assert [chunks for chunks in _splits(text.format(own)) if _streamed(chunks, vault) != want] == []


def test_an_address_that_ends_in_the_callers_stand_in_is_redacted():
    vault = Vault(session_id="s")
    own = vault.get_or_create_token("anna.berg@firma.example", "EMAIL")
    assert "kim4821" not in _whole(f"Write to kim4821@mail.{own} today.", vault)


def test_a_key_the_model_wrote_beside_a_long_stand_in_is_redacted():
    vault = StatelessCryptoVault()
    key = "aZ3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zB8"
    own = vault.get_or_create_token("anna.berg@firma.example", "EMAIL")
    for text in (f"{key}-{own}", f"{own}={key}"):
        out = _whole(text, vault)
        assert key not in out and "anna.berg@firma.example" in out


def test_a_made_up_name_does_not_hide_the_address_around_it():
    """The reason a made-up name stays visible to the detectors: it can be the street of an address
    that the model wrote. With a filler there, no address is found and all of it is shown."""
    vault = Vault(session_id="s")
    own = vault.get_or_create_token("Kim", "PERSON")
    assert own.isalpha()
    assert _whole(f"Send it to 2457 {own} Avenue.", vault) == "Send it to [POSTAL_ADDRESS_REDACTED]."
    assert _whole(f"Ask {own} about it.", vault) == "Ask Kim about it."


def test_a_reply_with_hidden_characters_restores_the_stand_in_and_redacts_the_rest():
    vault = Vault(session_id="s")
    own = vault.get_or_create_token("+49 30 1234567", "PHONE")
    out = _whole(f"Call {own} or write to bob＠example.org.", vault)
    assert out == "Call +49 30 1234567 or write to [EMAIL_REDACTED]."


def test_tool_arguments_and_fields_beside_the_text_leave_the_stand_in():
    vault = Vault(session_id="s")
    own = vault.get_or_create_token("+49 30 1234567", "PHONE")
    text = json.dumps({"to": own, "note": f"call {own} 24 hours before, and then once more on the day itself"})
    expected = text.replace(own, "+49 30 1234567")
    view = json_escaped_vault(vault)
    assert [chunks for chunks in _splits(text) if _streamed(chunks, view) != expected] == []
    for at in range(1, len(own)):
        assert _redact_across_join(f"call {own[:at]}", f"{own[at:]} 24 hours", vault) == f"{own[at:]} 24 hours"


def test_with_the_scan_off_no_stand_in_is_looked_for(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)

    def reached(*_args, **_kwargs):
        raise AssertionError("the reply scan ran")

    monkeypatch.setattr(streaming, "model_values", reached)
    monkeypatch.setattr(ReplyScan, "__init__", reached)
    monkeypatch.setattr(Vault, "stand_ins_in", reached)
    vault = Vault(session_id="s")
    text = f"I will call {vault.get_or_create_token('+49 30 1234567', 'PHONE')} tomorrow. {MODEL_PHONE}"
    expected = f"I will call +49 30 1234567 tomorrow. {MODEL_PHONE}"
    assert vault.rehydrate(text) == expected
    assert _streamed(text, vault) == expected


# Over HTTP: the provider answers with the stand-in it was sent.


def _provider(form: str, size: int):
    async def answer(request: httpx.Request) -> httpx.Response:
        seen = json.loads(await request.aread())["messages"][-1]["content"]
        text = form.replace("{}", re.search("<<(.*)>>", seen)[1])
        if not size:
            message = {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
            return httpx.Response(200, json={"choices": [message]})
        choices = [{"index": 0, "delta": {"content": text[i : i + size]}} for i in range(0, len(text), size)]
        choices.append({"index": 0, "delta": {}, "finish_reason": "stop"})
        body = "".join(f"data: {json.dumps({'choices': [choice]})}\n\n" for choice in choices)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=body + "data: [DONE]\n\n")

    return httpx.MockTransport(answer)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [0, 1, 4, 20])
@pytest.mark.parametrize("mode", ["SYNTHETIC", "STATELESS_CRYPTO"])
@pytest.mark.parametrize("value", ["+49 30 1234567", "GB29NWBK60161331926819", "anna.berg@firma.example"])
async def test_the_client_gets_its_own_value(monkeypatch, value, mode, size):
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", "vk-user-0")
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({"vk-user-0"}))
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "upstream")
    form = STREAMED_FORMS[0] + f" Or {MODEL_PHONE}."
    app = proxy_main.app
    async with app.router.lifespan_context(app):
        app.state.http_client = httpx.AsyncClient(transport=_provider(form, size))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as client:
            response = await client.post(
                "/v1/chat/completions",
                headers={"Authorization": "Bearer vk-user-0", "X-Shield-Masking-Mode": mode},
                json={
                    "model": "gpt-4o",
                    "stream": bool(size),
                    "messages": [{"role": "user", "content": f"Reach me at <<{value}>> please"}],
                },
            )
    assert response.status_code == 200, response.text
    if size:
        events = [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]
        text = "".join(c["delta"].get("content") or "" for event in events for c in event["choices"])
    else:
        text = response.json()["choices"][0]["message"]["content"]
    assert text == form.replace("{}", value).replace(MODEL_PHONE, "[PHONE_REDACTED]")


def test_a_vault_of_another_kind_is_read_as_before():
    """One with a token map only: a stand-in the detector finds exactly is left."""
    vault = SimpleNamespace(token_to_original={"415-555-0199": "415-555-0132"})
    text = f"Call 415-555-0199 or {MODEL_PHONE}."
    assert redact_model_originated_text(text, vault) == "Call 415-555-0199 or [PHONE_REDACTED]."  # type: ignore[arg-type]
