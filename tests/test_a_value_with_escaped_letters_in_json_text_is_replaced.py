"""json.dumps writes every non-ASCII letter as \\uXXXX. A value that holds one is replaced whole when it stands
inside a text of the JSON, as the same value with the plain letter is.

Checked on what the provider receives. Backslashes are built with chr(92) so no tool or editor can
collapse them.
"""

import itertools
import json
import re
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

client = TestClient(app)
BS = chr(92)
VALUES = {
    "german-start": "\u00fcberGeheim-77x",
    "german-middle": "Geheim\u00fcber-77x",
    "german-end": "Geheim-77x\u00fc",
    "cyrillic": "\u043f\u0430\u0440\u043e\u043b\u044c-77x",
    "chinese": "\u5bc6\u7801\u662f-77x",
    "two-escapes-for-one-character": "Geheim\U0001f511-77x",
}
# (the text of a file or a log, with the value at "<>")
SHAPES = {
    "assignment": "DB_PASS=<>\nDB_HOST=db1",
    "after-a-colon": "user: app\npassword: <>\nhost: db1",
    "url": "DSN is postgres://app:<>@db1/shop for now",
}
ROUTES = ["chat/completions", "responses", "messages"]
_sessions = itertools.count()


@pytest.fixture(autouse=True)
def _limits(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_RPM", 10**6)
    monkeypatch.setattr(settings, "RATE_LIMIT_BURST", 10**6)
    monkeypatch.setattr(settings, "SHIELD_DEFAULT_MASKING_MODE", "STRUCTURAL_TAG")


def _json(text: str, upper: bool = False) -> str:
    written = json.dumps({"content": text})
    return re.sub(r"\\u([0-9a-f]{4})", lambda one: BS + "u" + one[1].upper(), written) if upper else written


def _check(sent: str, shape: str) -> None:
    """The JSON is whole, and one stand-in is all that is left of the value."""
    before, after = SHAPES[shape].split("<>")
    content = json.loads(sent)["content"]
    assert content.startswith(before) and content.endswith(after), content
    stand_in = content[len(before) : len(content) - len(after)]
    assert re.fullmatch(r"\[[A-Z_]+_1\]", stand_in), content


def _ask(httpx_mock, route: str, text: str, stream: bool) -> str:
    """The tool result that the provider receives for `text`."""
    if route == "messages":
        answer = {"id": "m1", "type": "message", "role": "assistant", "model": "m", "content": [], "stop_reason": "end_turn"}
    elif route == "responses":
        answer = {"id": "r1", "object": "response", "output": []}
    else:
        answer = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]}
    if stream:
        httpx_mock.add_response(headers={"Content-Type": "text/event-stream"}, content=b"data: [DONE]\n\n")
    else:
        httpx_mock.add_response(json=answer)
    body: dict = {"model": "gpt-4o", "stream": stream}
    if route == "responses":
        call = {"type": "function_call", "call_id": "c1", "name": "f", "arguments": "{}"}
        body["input"] = [call, {"type": "function_call_output", "call_id": "c1", "output": text}]
    elif route == "messages":
        asked = {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "f", "input": {}}]}
        result = {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": text}]}
        body.update(model="claude-sonnet-4-5", max_tokens=100, messages=[{"role": "user", "content": "hi"}, asked, result])
    else:
        call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}
        asked = {"role": "assistant", "content": None, "tool_calls": [call]}
        body["messages"] = [{"role": "user", "content": "hi"}, asked, {"role": "tool", "tool_call_id": "c1", "content": text}]
    headers = {"X-Session-ID": f"escaped-{next(_sessions)}"}
    key = "sk-" + "proj-escape-test"
    headers.update({"x-api-key": key, "anthropic-version": "2023-06-01"} if route == "messages" else {"Authorization": f"Bearer {key}"})
    response = client.post(f"/v1/{route}", headers=headers, json=body)
    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)
    if route == "responses":
        return sent["input"][1]["output"]
    last = sent["messages"][-1]["content"]
    if route == "messages":
        last = last[0]["content"]
        return last if isinstance(last, str) else last[0]["text"]
    return last


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("name", list(VALUES))
def test_the_provider_gets_a_stand_in(httpx_mock, name, shape, route):
    _check(_ask(httpx_mock, route, _json(SHAPES[shape].replace("<>", VALUES[name])), stream=False), shape)


@pytest.mark.parametrize("route", ROUTES)
def test_the_provider_gets_a_stand_in_when_the_reply_is_streamed(httpx_mock, route):
    text = _json(SHAPES["assignment"].replace("<>", VALUES["german-start"]))
    _check(_ask(httpx_mock, route, text, stream=True), "assignment")


@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("upper", [False, True])
@pytest.mark.parametrize("name", list(VALUES))
def test_the_guard_api_answers_with_a_stand_in(monkeypatch, name, upper, shape):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    text = _json(SHAPES[shape].replace("<>", VALUES[name]), upper)
    headers = {"Authorization": "Bearer " + "sk-" + "proj-escape-test", "X-Session-ID": f"escaped-{next(_sessions)}"}
    response = client.post("/v1/guard/redact", headers=headers, json={"texts": [text]})
    assert response.status_code == 200, response.text
    _check(response.json()["texts"][0], shape)


@pytest.mark.parametrize("shape", list(SHAPES))
@pytest.mark.parametrize("name", list(VALUES))
def test_a_value_is_kept_as_it_was_written(name, shape):
    vault = Vault(synthetic=False)
    text = _json(SHAPES[shape].replace("<>", VALUES[name]))
    sent = pii_engine.redact_text(text, vault)
    _check(sent, shape)
    assert vault.rehydrate(sent) == text
    assert list(vault.token_to_original.values()) == [json.dumps(VALUES[name])[1:-1]]


# Values that other detectors read: each is found with the plain letter.
OTHERS = {
    "phone-with-other-hyphens": "call 415\u2011555\u20112671 now",
    "phone-with-other-spaces": "call +1\u00a0415\u00a0555\u00a02671 now",
    "ssn-with-other-hyphens": "SSN 123\u201145\u20116789",
    "card-in-wide-digits": "card \uff14\uff11111 1111 1111 1111 now",
    "quoted": "password = '\u00fcberGeheim-77x' # new",
    "flag": "mysql --password \u00fcberGeheim-77x -h db1",
    "email-after-a-letter": "\u043f\u043e\u0447\u0442\u0430:nancy@example.com",
}


@pytest.mark.parametrize("name", list(OTHERS))
def test_every_detector_reads_the_letters(name):
    """The same is found, at the same place, whether the text spells its letters as escapes or not."""
    plain, escaped = (json.dumps({"content": OTHERS[name]}, ensure_ascii=ascii) for ascii in (False, True))
    sent = [pii_engine.redact_text(text, Vault(synthetic=False)) for text in (plain, escaped)]
    assert sent[0] != plain
    assert json.loads(sent[1]) == json.loads(sent[0])


def test_the_python_call_answers_with_a_stand_in():
    """In a new process: Shield refuses one that runs the server."""
    code = "import sys; from llm_shield_proxy import Shield; print(ascii(Shield().redact(sys.argv[1])))"
    text = _json(SHAPES["assignment"].replace("<>", VALUES["german-start"]))
    done = subprocess.run([sys.executable, "-c", code, text], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-500:]
    assert "77x" not in done.stdout and "Geheim" not in done.stdout, done.stdout
