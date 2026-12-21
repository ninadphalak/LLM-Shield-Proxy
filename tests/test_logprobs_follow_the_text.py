"""Log probabilities never carry a text the client does not get.

`logprobs` repeats the reply's text token by token. Where the proxy restored, redacted or still
holds that text, the token list beside it is dropped; where the text is what the provider sent, the
list goes out as it came. A stream with response redaction on carries no token list.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

KEY = {"Authorization": "Bearer " + "sk-" + "proj-" + "logprobs-test", "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
EMAIL = "maria.lindqvist@example.org"
INVENTED = "nuwpcbba@example.com"
STAND_IN = re.compile(r"\[EMAIL_[^\]]*\]")
GEMINI = "/v1beta/models/gemini-2.0-flash:"
BODIES: Dict[str, Dict[str, Any]] = {
    "/v1/chat/completions": {"messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
    "/v1/completions": {"prompt": f"mail {EMAIL}"},
    "/v1/responses": {"input": f"mail {EMAIL}"},
    "/api/chat": {"messages": [{"role": "user", "content": f"mail {EMAIL}"}]},
    GEMINI: {"contents": [{"role": "user", "parts": [{"text": f"mail {EMAIL}"}]}]},
}
PATHS = sorted(BODIES)


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)


def pieces(text: str) -> List[str]:
    return re.findall(r"(?s).{1,4}", text)


def tokens(text: str) -> List[Dict[str, Any]]:
    return [{"token": t, "logprob": -0.1, "bytes": list(t.encode()), "top_logprobs": [{"token": t, "logprob": -0.1}]}
            for t in pieces(text)]


def reply(path: str, text: str) -> Dict[str, Any]:
    """A whole reply that says `text`, with its log probabilities."""
    if path == "/v1/chat/completions":
        return {"id": "c", "object": "chat.completion", "choices": [
            {"index": 0, "message": {"role": "assistant", "content": text}, "logprobs": {"content": tokens(text)}, "finish_reason": "stop"}]}
    if path == "/v1/completions":
        legacy = {"tokens": pieces(text), "token_logprobs": [-0.1] * len(pieces(text)), "top_logprobs": [{t: -0.1} for t in pieces(text)]}
        return {"id": "c", "object": "text_completion", "choices": [{"index": 0, "text": text, "logprobs": legacy, "finish_reason": "stop"}]}
    if path == "/v1/responses":
        part = {"type": "output_text", "text": text, "annotations": [], "logprobs": tokens(text)}
        return {"id": "r", "object": "response", "output": [{"type": "message", "id": "m", "content": [part]}]}
    if path == "/api/chat":
        return {"model": "m", "message": {"role": "assistant", "content": text}, "logprobs": tokens(text), "done": True}
    chosen = {"chosenCandidates": [{"token": t, "logProbability": -0.1} for t in pieces(text)]}
    return {"candidates": [{"index": 0, "content": {"parts": [{"text": text}], "role": "model"}, "logprobsResult": chosen, "finishReason": "STOP"}]}


def stream(path: str, text: str) -> List[Dict[str, Any]]:
    """The same reply as a stream, four characters an event, each with its log probability."""
    out: List[Dict[str, Any]] = []
    for piece in pieces(text):
        event = reply(path, piece)
        if path == "/v1/chat/completions":
            event["choices"][0]["delta"] = {"content": event["choices"][0].pop("message")["content"]}
        if "choices" in event:
            event["choices"][0]["finish_reason"] = None
        if path == "/v1/responses":
            event = {"type": "response.output_text.delta", "item_id": "m", "output_index": 0, "content_index": 0,
                     "delta": piece, "logprobs": tokens(piece)}
        if path == "/api/chat":
            event["done"] = False
        if path == GEMINI:
            del event["candidates"][0]["finishReason"]
        out.append(event)
    if path == "/v1/responses":
        out.append({"type": "response.output_text.done", "item_id": "m", "output_index": 0, "content_index": 0,
                    "text": text, "logprobs": tokens(text)})
        out.append({"type": "response.completed", "response": reply(path, text)})
    return out


def ask(httpx_mock, path: str, text: str, streamed: bool) -> httpx.Response:
    """The client's reply when the provider says `text`, {t} being the stand-in it received."""

    def answer(request: httpx.Request) -> httpx.Response:
        found = STAND_IN.search(request.content.decode())
        assert found
        said = text.replace("{t}", found.group(0))
        if not streamed:
            return httpx.Response(200, json=reply(path, said))
        prefix, end = ("", "\n") if path == "/api/chat" else ("data: ", "\n\n")
        parts = [(prefix + json.dumps(event) + end).encode() for event in stream(path, said)]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(parts))

    httpx_mock.add_callback(answer, method="POST")
    url = path + ("streamGenerateContent?alt=sse" if streamed else "generateContent") if path == GEMINI else path
    response = client.post(url, headers=KEY, json={"model": "m", "stream": streamed, **BODIES[path]})
    assert response.status_code == 200, response.text
    return response


def events(response: httpx.Response) -> List[Any]:
    lines = [line.removeprefix("data: ") for line in response.text.splitlines()]
    return [json.loads(line) for line in lines if line and line != "[DONE]"]


def spelled(node: Any) -> str:
    """Everything the log probabilities of a reply spell, from tokens, keys and bytes."""
    if isinstance(node, list):
        return "".join(spelled(item) for item in node)
    if not isinstance(node, dict):
        return ""
    out = ""
    for key, value in node.items():
        if key in ("logprobs", "logprobsResult") and value:
            tokens_in = value if isinstance(value, list) else value.get("content") or value.get("tokens") or value["chosenCandidates"]
            out += "".join(t if isinstance(t, str) else t["token"] for t in tokens_in)
            out += "|" + "".join(bytes(t.get("bytes", [])).decode() for t in tokens_in if isinstance(t, dict))
        else:
            out += spelled(value)
    return out


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("streamed", [False, True])
def test_the_tokens_of_a_restored_value_are_dropped(httpx_mock, path, streamed):
    response = ask(httpx_mock, path, "I will write to {t} today, as you asked me to", streamed)

    found = spelled(events(response))
    assert "EMAI" not in found and "L_1" not in found
    assert STAND_IN.search(response.text) is None
    # In a stream only the events that carry the value lose their tokens.
    assert ("I wi" in found and "aske" in found) is streamed


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("streamed", [False, True])
def test_the_tokens_of_a_redacted_value_are_dropped(httpx_mock, monkeypatch, path, streamed):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    response = ask(httpx_mock, path, f"write to {INVENTED} today, or to {{t}} if you like that better", streamed)

    assert spelled(events(response)) == ""
    assert INVENTED not in response.text


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("streamed", [False, True])
def test_the_tokens_of_an_unchanged_text_are_kept(httpx_mock, path, streamed):
    text = "Nothing to restore in this reply."
    response = ask(httpx_mock, path, text, streamed)

    sent = stream(path, text) if streamed else [reply(path, text)]
    assert events(response) == sent


@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/completions", "/v1/responses"])
def test_a_whole_reply_the_scan_leaves_alone_keeps_its_tokens(httpx_mock, monkeypatch, path):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    text = "Nothing to redact in this reply."
    assert events(ask(httpx_mock, path, text, False)) == [reply(path, text)]


@pytest.mark.parametrize("legacy", [False, True])
def test_a_value_only_the_tokens_spell_is_dropped(httpx_mock, monkeypatch, legacy):
    """The text beside the tokens says something else: the tokens are read together on their own."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    path = "/v1/completions" if legacy else "/v1/chat/completions"
    body = reply(path, "all fine")
    body["choices"][0]["logprobs"] = reply(path, f"mail {INVENTED} now")["choices"][0]["logprobs"]
    httpx_mock.add_response(method="POST", json=body)
    response = client.post(path, headers=KEY, json={"model": "m", **BODIES[path]})

    assert response.json()["choices"][0]["logprobs"] is None
    assert "all fine" in response.text


def test_an_argument_a_tool_names_logprobs_is_restored(httpx_mock):
    """Inside a tool call's arguments the names are the caller's own."""

    def answer(request: httpx.Request) -> httpx.Response:
        stand_in = STAND_IN.search(request.content.decode()).group(0)  # type: ignore[union-attr]
        block = {"type": "tool_use", "id": "t", "name": "f", "input": {"to": stand_in, "logprobs": [{"token": stand_in}]}}
        return httpx.Response(200, json={"id": "m", "type": "message", "role": "assistant", "content": [block]})

    httpx_mock.add_callback(answer, method="POST")
    body = {"model": "claude-3", "max_tokens": 9, "messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
    response = client.post("/v1/messages", headers=KEY, json=body)
    assert response.json()["content"][0]["input"] == {"to": EMAIL, "logprobs": [{"token": EMAIL}]}


@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/completions", "/v1/responses", "/api/chat", GEMINI])
@pytest.mark.parametrize("redact", [False, True])
def test_tokens_sent_apart_from_their_text_are_dropped_while_text_is_held(httpx_mock, monkeypatch, path, redact):
    """Some servers send the tokens of a text in an event of their own, with an empty text."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)

    def answer(request: httpx.Request) -> httpx.Response:
        stand_in = STAND_IN.search(request.content.decode()).group(0)  # type: ignore[union-attr]
        first, empty = stream(path, stand_in[:4])[0], stream(path, "abcd")[0]
        if path == "/v1/responses":
            empty["delta"] = ""
        elif path == "/v1/chat/completions":
            empty["choices"][0]["delta"]["content"] = ""
        elif path == "/v1/completions":
            empty["choices"][0]["text"] = ""
        elif path == "/api/chat":
            empty["message"]["content"] = ""
        else:
            empty["candidates"][0]["content"]["parts"][0]["text"] = ""
        prefix = "" if path == "/api/chat" else "data: "
        parts = [f"{prefix}{json.dumps(event)}\n\n".encode() for event in (first, empty)]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(parts))

    httpx_mock.add_callback(answer, method="POST")
    url = path + "streamGenerateContent?alt=sse" if path == GEMINI else path
    response = client.post(url, headers=KEY, json={"model": "m", "stream": True, **BODIES[path]})
    assert "abcd" not in spelled(events(response)) and "[EMA" not in spelled(events(response))


def test_a_stream_of_tokens_with_no_text_is_scanned_too(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    parts = []
    for event in stream("/v1/chat/completions", f"mail {INVENTED} now"):
        event["choices"][0]["delta"]["content"] = ""
        parts.append(f"data: {json.dumps(event)}\n\n".encode())
    httpx_mock.add_response(method="POST", headers={"content-type": "text/event-stream"}, stream=IteratorStream(parts))
    response = client.post("/v1/chat/completions", headers=KEY, json={"model": "m", "stream": True, **BODIES["/v1/chat/completions"]})
    assert len(events(response)) == len(parts) and spelled(events(response)) == ""


def everything(node: Any) -> str:
    """All tokens, bytes and alternatives of a reply's log probabilities, whatever the member is called."""
    if isinstance(node, list):
        return "".join(everything(item) for item in node)
    if not isinstance(node, dict):
        return ""
    out = ""
    for key, value in node.items():
        if key == "logprobs" and value:
            lists = [member for member in value.values() if isinstance(member, list)]
            for read in (lambda t: t["token"], lambda t: bytes(t["bytes"]).decode(), lambda t: t["top_logprobs"][0]["token"]):
                out += "".join(read(token) for member in lists for token in member) + "|"
        else:
            out += everything(value)
    return out


@pytest.mark.parametrize("member", ["reasoning_content", "future_field"])
@pytest.mark.parametrize("streamed", [False, True])
@pytest.mark.parametrize("redact", [False, True])
@pytest.mark.parametrize("beside", [False, True])
def test_every_member_of_logprobs_is_read_as_tokens(httpx_mock, monkeypatch, member, streamed, redact, beside):
    """`beside`: the text the tokens repeat is in the same event, else the tokens are all there is."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)

    def choice(text: str) -> Dict[str, Any]:
        said = {"reasoning_content": text if beside else "", "content": ""}
        # Whole replies: the tokens of the answer are an ordinary list beside the other member.
        spelled_out = {"content": tokens("fine"), member: tokens(text), "count": 3, "partial": False}
        return {"index": 0, "delta" if streamed else "message": said, "logprobs": spelled_out, "finish_reason": None}

    def answer(request: httpx.Request) -> httpx.Response:
        stand_in = STAND_IN.search(request.content.decode()).group(0)  # type: ignore[union-attr]
        text = f"write to {stand_in} or {INVENTED} then"
        if not streamed:
            return httpx.Response(200, json={"id": "c", "choices": [choice(text)]})
        parts = [f"data: {json.dumps({'id': 'c', 'choices': [choice(piece)]})}\n\n".encode() for piece in pieces(text)]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(parts))

    httpx_mock.add_callback(answer, method="POST")
    path = "/v1/chat/completions"
    response = client.post(path, headers=KEY, json={"model": "m", "stream": streamed, **BODIES[path]})
    found = everything(events(response))

    if redact or (beside and not streamed):
        assert found == ""
    elif beside:
        # Restore only, event by event: the tokens of the stand-in go, the others stay.
        assert "EMAI" not in found and "L_1" not in found and "writ" in found


@pytest.mark.parametrize("member", ["reasoning_content", "future_field"])
@pytest.mark.parametrize("streamed", [False, True])
def test_a_member_beside_an_unchanged_text_is_kept(httpx_mock, member, streamed):
    said = {"content": "all fine"}
    choice = {"index": 0, "delta" if streamed else "message": said, "logprobs": {"content": None, member: tokens("all fine")}, "finish_reason": None}
    body = json.dumps({"id": "c", "choices": [choice]})
    if streamed:
        httpx_mock.add_response(method="POST", headers={"content-type": "text/event-stream"}, stream=IteratorStream([f"data: {body}\n\n".encode()]))
    else:
        httpx_mock.add_response(method="POST", json=json.loads(body))
    path = "/v1/chat/completions"
    response = client.post(path, headers=KEY, json={"model": "m", "stream": streamed, **BODIES[path]})
    assert events(response) == [json.loads(body)]


@pytest.mark.parametrize("name", ["input", "args"])
def test_an_argument_named_logprobs_is_kept_when_another_is_redacted(httpx_mock, monkeypatch, name):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    arguments = {"to": INVENTED, "logprobs": {"wanted": ["a", "b"]}}
    if name == "input":
        path, reply_body = "/v1/messages", {"type": "message", "content": [{"type": "tool_use", "id": "t", "name": "f", "input": arguments}]}
        body: Dict[str, Any] = {"model": "c", "max_tokens": 9, "messages": [{"role": "user", "content": "go"}]}
    else:
        path, body = GEMINI + "generateContent", {"contents": [{"role": "user", "parts": [{"text": "go"}]}]}
        reply_body = {"candidates": [{"index": 0, "content": {"parts": [{"functionCall": {"name": "f", "args": arguments}}]}}]}
    httpx_mock.add_response(method="POST", json=reply_body)
    text = client.post(path, headers=KEY, json=body).text
    assert INVENTED not in text and '"logprobs":{"wanted":["a","b"]}' in text
