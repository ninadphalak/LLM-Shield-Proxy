"""A streamed reply to a `"jsonrpc": "2.0"` body gets the rules of every other stream.

The canary ends it, response redaction scans it, and a value is restored only into the object that
carries its ciphertext. Such a body posted to a route that streams without `"stream": true` (Ollama,
Gemini) is covered with response redaction on as well.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

KEY = {"Authorization": "Bearer " + "sk-" + "proj-" + "json-rpc-test"}
EMAIL = "maria.lindqvist@example.org"
OTHER = "ines.moreau@example.net"
INVENTED = "nuwpcbba@example.com"
CANARY = "CANARY-0123456789"
CHAT, OLLAMA, GEMINI = "/v1/chat/completions", "/api/chat", "/v1beta/models/g:streamGenerateContent?alt=sse"


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


def ask(httpx_mock, path: str, results: Callable[[Dict[str, Any]], List[Any]], width: int = 0) -> str:
    """The client's stream when the provider sends one JSON-RPC event per result, given the arguments it received."""

    def answer(request: httpx.Request) -> httpx.Response:
        arguments = json.loads(request.content)["params"]["arguments"]
        assert EMAIL not in request.content.decode()
        prefix, end = ("", "\n") if path == OLLAMA else ("data: ", "\n\n")
        raw = "".join(r if isinstance(r, str) else prefix + json.dumps({"jsonrpc": "2.0", "id": 1, "result": r}) + end
                      for r in results(arguments)).encode()
        parts = [raw[i : i + width] for i in range(0, len(raw), width)] if width else [raw]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(parts))

    httpx_mock.add_callback(answer, method="POST")
    body: Dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"arguments": {"email": EMAIL, "to": [OTHER], "note": "plain"}}}
    if path == CHAT:
        body["stream"] = True
    response = client.post(path, headers=KEY, json=body)
    assert response.status_code == 200, response.text
    return response.text


def results_of(text: str) -> List[Any]:
    lines = [line.removeprefix("data: ") for line in text.splitlines()]
    return [json.loads(line)["result"] for line in lines if line]


@pytest.mark.parametrize("path", [CHAT, OLLAMA, GEMINI])
@pytest.mark.parametrize("width", [0, 1, 50])
def test_an_echoed_body_comes_back_as_the_client_sent_it(httpx_mock, path, width):
    text = ask(httpx_mock, path, lambda arguments: [{"echo": arguments}, {"done": True}], width)
    assert results_of(text) == [{"echo": {"email": EMAIL, "to": [OTHER], "note": "plain"}}, {"done": True}]


@pytest.mark.parametrize("path", [CHAT, OLLAMA, GEMINI])
def test_a_value_is_restored_only_beside_its_own_ciphertext(httpx_mock, path):
    def results(arguments: Dict[str, Any]) -> List[Any]:
        sealed = {k: v for k, v in arguments.items() if k == "_ctx_hash_email"}
        return [{"first": sealed, "second": {"email": "nobody"}}, {"email": "none"}, {"third": {"email": arguments["email"], **sealed}}]

    found = results_of(ask(httpx_mock, path, results))
    assert found == [{"first": {}, "second": {"email": "nobody"}}, {"email": "none"}, {"third": {"email": EMAIL}}]


@pytest.mark.parametrize("path", [CHAT, OLLAMA, GEMINI])
@pytest.mark.parametrize("escaped", [False, True])
def test_the_canary_ends_the_stream(httpx_mock, monkeypatch, path, escaped):
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", True)
    monkeypatch.setattr(settings, "CANARY_TOKEN", CANARY)
    written = CANARY.replace("-", "\\u002d") if escaped else CANARY
    prefix = "" if path == OLLAMA else "data: "

    text = ask(httpx_mock, path, lambda _: [{"said": "before"}, f'{prefix}{{"jsonrpc":"2.0","result":{{"said":"{written}"}}}}\n', {"said": "after"}], 9)
    assert "before" in text and "after" not in text
    assert "0123456789" not in text


@pytest.mark.parametrize("path", [CHAT, OLLAMA, GEMINI])
def test_response_redaction_scans_the_reply(httpx_mock, monkeypatch, path):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    text = ask(httpx_mock, path, lambda arguments: [{"said": f"ask {INVENTED} too", "echo": {k: v for k, v in arguments.items() if k != "to"}}])
    said = results_of(text)[0]
    assert said["said"] == "ask [EMAIL_REDACTED] too" and said["echo"]["note"] == "plain"
    assert not any(key.startswith("_ctx_hash_") for key in said["echo"])


def test_a_line_that_is_not_json_leaves_without_the_values(httpx_mock):
    text = ask(httpx_mock, CHAT, lambda a: [f'data: {{"email": "{a["email"]}", "_ctx_hash_email": "{a["_ctx_hash_email"]}"\n\n', {"ok": 1}])
    assert EMAIL not in text and '"ok"' in text.replace("'", '"')


def test_a_ciphertext_field_of_another_type_does_not_end_the_stream(httpx_mock):
    text = ask(httpx_mock, CHAT, lambda a: [{"email": "x", "_ctx_hash_email": 7}, {"ok": a["note"]}])
    assert results_of(text)[-1] == {"ok": "plain"}


RPC_ROUTES = [CHAT, "/v1/completions", "/v1/responses", "/v1/messages", OLLAMA, GEMINI]


@pytest.mark.parametrize("path", RPC_ROUTES)
def test_the_protocol_version_stays_as_sent_with_response_redaction_on(httpx_mock, monkeypatch, path):
    """The same "2.0" in event after event is not one growing text, so it is never read as an address."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    events = [{"jsonrpc": "2.0", "id": 1, "result": {"n": f"step {i}", "by": INVENTED}} for i in range(12)]
    prefix, end = ("", "\n") if path == OLLAMA else ("data: ", "\n\n")
    raw = "".join(prefix + json.dumps(event) + end for event in events).encode()
    httpx_mock.add_response(headers={"content-type": "text/event-stream"}, stream=IteratorStream([raw]))
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "stream": True, "params": {"arguments": {"a": "b"}}}
    text = client.post(path, headers=KEY, json=body).text
    replies = [json.loads(line.removeprefix("data: ")) for line in text.splitlines() if "{" in line]
    assert [reply["jsonrpc"] for reply in replies if "jsonrpc" in reply] == ["2.0"] * 12
    assert INVENTED not in text


@pytest.mark.parametrize("pieces", [["2.0", "10.1.", "2.3"], ["10.1", "2.0", ".3.4"], ["mail ab", "2.0", "@example.com"], ["2.0", "2.0", " 456-78", "-9012"],
                                    ["10.1.", "2.0"], ["2.0", "2.0", ".3.4"]])
@pytest.mark.parametrize("field", ["jsonrpc", "note"])
def test_a_value_cut_across_events_of_a_field_is_still_caught(monkeypatch, field, pieces):
    """Only the constant alone is left out of the join: any other text in the field is joined with it."""
    from llm_shield_proxy.engines.vault import Vault
    from llm_shield_proxy.streaming.streaming import _SiblingPathTails

    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    vault, tails = Vault(synthetic=False), _SiblingPathTails()
    out = [tails.scan(f".{field}", piece, vault) for piece in pieces]
    assert any("_REDACTED]" in piece for piece in out), out


def test_the_version_of_many_nested_messages_keeps_the_memory_bounded(monkeypatch):
    from llm_shield_proxy.engines.vault import Vault
    from llm_shield_proxy.streaming.streaming import MAX_SIBLING_PATHS, _SiblingPathTails

    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    vault, tails = Vault(synthetic=False), _SiblingPathTails()
    for number in range(300):
        for _ in range(3):
            assert tails.scan(f".k{number}.jsonrpc", "2.0", vault) == "2.0"
    assert len(tails) == MAX_SIBLING_PATHS


def test_equal_pieces_of_a_value_in_another_field_are_still_joined(monkeypatch):
    from llm_shield_proxy.engines.vault import Vault
    from llm_shield_proxy.streaming.streaming import _SiblingPathTails

    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    vault, tails = Vault(synthetic=False), _SiblingPathTails()
    assert "4242" * 4 not in "".join(tails.scan(".note", "4242", vault) for _ in range(4))
    for path in (".version", ".xjsonrpc"):  # a name that only ends in jsonrpc is another field
        assert any("_REDACTED]" in tails.scan(path, "2.0", vault) for _ in range(3))
