"""A secret that only its field name gives away, in JSON that stands as a string inside other JSON, is replaced
whole: with and without a space after the colon, and with quotes and backslashes in the value.

JavaScript's JSON.stringify writes no space after the colon. Checked on what the provider receives.
Backslashes are built with chr(92) so no tool or editor can collapse them.
"""

import itertools
import json

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import _LABELED_VALUE_MAX_CHARS, pii_engine
from llm_shield_proxy.engines.vault import Vault

client = TestClient(app)
BS = chr(92)
SECRET = "ggNdQrKkV7mPz2LwXt84"
FIELDS = {
    "password": "PASSWORD",
    "api_key": "SECRET_KEY",
    "token": "SECRET_KEY",
    "secret": "SECRET_KEY",
    "access_token": "SECRET_KEY",
    "client_secret": "SECRET_KEY",
}
SPACES = {"compact": (",", ":"), "spaced": (", ", ": ")}
ROUTES = ["tool-result", "tool-call", "responses", "messages", "user-message"]
_sessions = itertools.count()


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")


def _nested(field: str, value: str, spaces: str, levels: int = 1) -> str:
    text = json.dumps({"user": "app", field: value, "port": 5}, separators=SPACES[spaces])
    for _ in range(levels):
        text = json.dumps({"status": 200, "body": text}, separators=SPACES[spaces])
    return text


def _inner(text: str, levels: int = 1) -> dict:
    """The innermost object. Fails when a level is no JSON any more."""
    read = json.loads(text)
    for _ in range(levels):
        read = json.loads(read["body"])
    return read


def _ask(httpx_mock, route: str, text: str) -> tuple:
    """(what the provider receives for `text`, what the client gets when the provider repeats it)."""
    headers = {"X-Session-ID": f"nested-{next(_sessions)}", "Authorization": "Bearer " + "sk-" + "proj-nested-test"}
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": text if route == "tool-call" else "{}"}}
    asked = {"role": "assistant", "content": None, "tool_calls": [call]}
    path, body = "chat/completions", {"model": "gpt-4o"}
    if route == "user-message":
        body["messages"] = [{"role": "user", "content": text}]
    elif route == "tool-result":
        body["messages"] = [{"role": "user", "content": "x"}, asked, {"role": "tool", "tool_call_id": "c1", "content": text}]
    elif route == "tool-call":
        body["messages"] = [{"role": "user", "content": "x"}, asked, {"role": "tool", "tool_call_id": "c1", "content": "ok"}]
    elif route == "responses":
        path = "responses"
        made = {"type": "function_call", "call_id": "c1", "name": "f", "arguments": "{}"}
        body["input"] = [made, {"type": "function_call_output", "call_id": "c1", "output": text}]
    else:
        path = "messages"
        used = {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "f", "input": {}}]}
        result = {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": text}]}
        body.update(model="claude-sonnet-4-5", max_tokens=9, messages=[{"role": "user", "content": "x"}, used, result])
        headers = {"X-Session-ID": headers["X-Session-ID"], "x-api-key": "sk-" + "proj-nested-test", "anthropic-version": "2023-06-01"}

    received = []

    def provider(request):
        import httpx

        sent = json.loads(request.content)
        if route == "responses":
            seen = sent["input"][1]["output"]
        elif route == "tool-call":
            seen = sent["messages"][1]["tool_calls"][0]["function"]["arguments"]
        else:
            seen = sent["messages"][-1]["content"]
            if route == "messages":
                seen = seen[0]["content"]
                seen = seen if isinstance(seen, str) else seen[0]["text"]
        received.append(seen)
        if route == "responses":
            part = {"type": "output_text", "text": seen}
            return httpx.Response(200, json={"id": "r1", "object": "response", "output": [{"type": "message", "role": "assistant", "content": [part]}]})
        if route == "messages":
            reply = {"id": "m1", "type": "message", "role": "assistant", "model": "m", "content": [{"type": "text", "text": seen}]}
            return httpx.Response(200, json={**reply, "stop_reason": "end_turn"})
        message = {"role": "assistant", "content": seen}
        return httpx.Response(200, json={"choices": [{"index": 0, "message": message, "finish_reason": "stop"}]})

    httpx_mock.add_callback(provider)
    response = client.post(f"/v1/{path}", headers=headers, json=body)
    assert response.status_code == 200, response.text
    reply = response.json()
    if route == "responses":
        return received[0], reply["output"][0]["content"][0]["text"]
    if route == "messages":
        return received[0], reply["content"][0]["text"]
    return received[0], reply["choices"][0]["message"]["content"]


@pytest.mark.parametrize("spaces", list(SPACES))
@pytest.mark.parametrize("route", ROUTES)
def test_the_provider_gets_a_stand_in_and_the_client_the_value(httpx_mock, route, spaces):
    text = _nested("password", SECRET, spaces)
    sent, back = _ask(httpx_mock, route, text)
    assert _inner(sent) == {"user": "app", "password": "[PASSWORD_1]", "port": 5}
    assert back == text


# A quote or a backslash in the value has more backslashes than the quotes around it.
VALUES = {
    "plain": SECRET,
    "quote": 'x"' + SECRET,
    "quotes": 'a"b"' + SECRET + '"',
    "backslash": "ab" + BS + SECRET,
    "backslash-last": SECRET + BS,
    "backslash-and-quote": "a" + BS + '"' + SECRET,
    "signs": "x&y<z>'" + SECRET,
    "spaces": "ab cd " + SECRET,
    "accent": "\u00fc" + SECRET,
}


@pytest.mark.parametrize("levels", [0, 1, 2])
@pytest.mark.parametrize("spaces", list(SPACES))
@pytest.mark.parametrize("name", list(VALUES))
def test_the_whole_value_is_replaced_at_every_level(name, spaces, levels):
    text = _nested("password", VALUES[name], spaces, levels)
    vault = Vault(synthetic=False)
    sent = pii_engine.redact_text(text, vault)
    assert _inner(sent, levels) == {"user": "app", "password": "[PASSWORD_1]", "port": 5}
    assert vault.rehydrate(sent) == text


@pytest.mark.parametrize("spaces", list(SPACES))
@pytest.mark.parametrize("field", list(FIELDS))
def test_every_name_of_a_secret(field, spaces):
    sent = pii_engine.redact_text(_nested(field, SECRET, spaces), Vault(synthetic=False))
    assert _inner(sent) == {"user": "app", field: f"[{FIELDS[field]}_1]", "port": 5}


# What JSON does not name as a secret stays as sent, without the space as with it.
@pytest.mark.parametrize("spaces", list(SPACES))
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("password", "string"),
        ("password", "${DB_PASS}"),
        ("password", "/run/secrets/db"),
        ("next_token", "abcdefghijkl"),
        ("sort_key", "created_at_desc"),
        ("path", "C:" + BS + "temp" + BS + "new"),
    ],
)
def test_no_secret_stays_as_sent(field, value, spaces):
    text = _nested(field, value, spaces)
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == text


@pytest.mark.parametrize("text", ["password:" + BS + "server" + BS + "share", "key:" + BS + "/" + BS + "/host", "token:" + BS + "n"])
def test_a_backslash_after_a_colon_that_opens_no_quotation(text):
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == text


def test_a_value_without_its_closing_quote_ends_at_the_next_escaped_one():
    """Cut off, or longer than a secret can be: what was replaced before still is."""
    cut_off = '{"b":"{' + BS + '"password' + BS + '": ' + BS + '"Tr0ub4dor' + BS * 3 + '"dor-and-3'
    sent = pii_engine.redact_text(cut_off, Vault(synthetic=False))
    assert "Tr0ub4dor" not in sent and "[PASSWORD_1]" in sent


def test_the_search_for_the_closing_quote_stops_at_the_longest_secret():
    """The closing quote comes after more characters than a secret has: the value is not taken up to there."""
    value = "Tr0ub4dor" + BS * 3 + '"' + "x" * (2 * _LABELED_VALUE_MAX_CHARS)
    text = '{"b":"{' + BS + '"password' + BS + '":' + BS + '"' + value + BS + '"}"}'
    vault = Vault(synthetic=False)
    sent = pii_engine.redact_text(text, vault)
    assert "Tr0ub4dor" not in sent
    assert max(map(len, vault.token_to_original.values())) <= _LABELED_VALUE_MAX_CHARS


@pytest.mark.parametrize("quote", ['"', BS + '"', BS * 3 + '"', "'"])
@pytest.mark.parametrize("label", ["password:", "password: ", "password="])
def test_text_against_the_closing_quote_goes_with_the_value(label, quote):
    """A quote that nobody escaped inside the value, or two parts that a shell joins."""
    for tail in (f"part2B9{quote}", f"part2B9{quote}part3C7{quote}", "part2B9 next"):
        text = f"{label}{quote}part1A8{quote}{tail}"
        masked = pii_engine.redact_text(text, Vault(synthetic=False))
        assert not [part for part in ("part1A8", "part2B9", "part3C7") if part in masked], masked


@pytest.mark.parametrize("quote", ['"', BS + '"'])
def test_a_field_name_against_the_closing_quote_keeps_its_own_value(quote):
    text = f"password:{quote}first1A8{quote}token:{quote}second2B9{quote}"
    masked = pii_engine.redact_text(text, Vault(synthetic=False))
    assert "first1A8" not in masked and "second2B9" not in masked


def test_what_follows_a_quoted_value_in_code_stays():
    text = 'connect(password="part1A8").run(), 5'
    assert pii_engine.redact_text(text, Vault(synthetic=False)) == 'connect(password="[PASSWORD_1]").run(), 5'
