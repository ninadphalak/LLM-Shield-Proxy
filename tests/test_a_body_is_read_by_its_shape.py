"""Which bodies of a provider route are JSON-RPC messages, and what the scan of every other body reads.

A message has a method, a result or an error, and only the members of the protocol. Every other body gets
the request walk, and a `jsonrpc` member in it changes nothing in the result.
"""

# ruff: noqa: F811 (the `vk` fixture is imported)
from __future__ import annotations

import base64
import io
import json
import re
import zipfile
from typing import Any, Dict

import httpx
import pytest

from llm_shield_proxy.engines import request_scan
from llm_shield_proxy.engines.pii_engine import CompiledProfile, pii_engine
from llm_shield_proxy.engines.vault import Vault
from tests.test_numbers_are_trusted_by_place import CARD, ORDINARY, ROUTES, client, settings, vk  # noqa: F401

EMAIL, NAME, SECRET = "marta.kowalczyk@example.org", "Marta_Kowalczyk", "Tr0ub4dor-x"
VERSION = {"jsonrpc": "2.0"}
MODES = ["STRUCTURAL_TAG", "SYNTHETIC", "SCRUB", "HMAC", "STATELESS_CRYPTO"]
UTF16 = base64.b64encode(b"\xff\xfe" + ("План " * 20 + EMAIL).encode("utf-16-le")).decode()


def _word_file(text: str) -> str:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>'
            f"{text}</w:t></w:r></w:p></w:body></w:document>",
        )
    return base64.b64encode(out.getvalue()).decode()


WORD_FILE = _word_file(f"mail {EMAIL}")
CHAT: Dict[str, Any] = {"model": "m", "messages": [{"role": "user", "content": f"mail {EMAIL}"}]}
TALK = {"messages": [{"role": "user", "name": NAME, "content": "hi"}]}

# Bodies with something each part of the request walk finds.
BODIES: Dict[str, Dict[str, Any]] = {
    "text": CHAT,
    "participant name": {"model": "m", **TALK},
    "password field": {"model": "m", "messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "id": "t", "name": "f", "input": {"password": SECRET}}]}]},
    "openai file": {"model": "m", "input": [{"role": "user", "content": [
        {"type": "input_file", "filename": "a.txt", "file_data": UTF16}]}]},
    "converse file": {"messages": [{"role": "user", "content": [
        {"document": {"name": "n", "format": "txt", "source": {"bytes": UTF16}}}]}]},
    "gemini file": {"contents": [{"parts": [{"inlineData": {"mimeType": "text/plain", "data": UTF16}}]}]},
    "document": {"model": "m", "messages": [{"role": "user", "content": [
        {"type": "document", "source": {"type": "base64", "data": WORD_FILE,
         "media_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document"}}]}]},
    "extra_body": {**CHAT, "extra_body": {"system": f"mail {EMAIL}", "metadata": {"password": SECRET}}},
    "conversation in a field": {**CHAT, "job": {"runs": [TALK]}},
    "conversation in extra_body": {**CHAT, "extra_body": {"job": {"runs": [TALK]}}},
    "message members": {**CHAT, "id": {"card": CARD}, "method": {"b": EMAIL}, "params": {"password": SECRET}},
    "params and no method": {"model": "m", "params": {"password": SECRET}},
    "a result and a prompt": {"model": "m", "result": {"password": SECRET}, "prompt": f"mail {EMAIL}"},
    "an object as model": {"id": 1, "method": "tools/call", "params": {}, "model": {"password": SECRET}},
    "an object as stream": {"id": 1, "method": "tools/call", "params": {}, "stream": [{"password": SECRET}]},
    "team code": {"model": "m", "messages": [{"role": "user", "content": "for team-blue"}]},
}
VALUES = (EMAIL, NAME, SECRET, UTF16, WORD_FILE, str(CARD), "team-blue")


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)
    monkeypatch.setattr(settings, "SHIELD_ENCRYPTION_KEY", "aa" * 32, raising=False)
    monkeypatch.setattr(settings, "DOCUMENT_SCAN", "redact")
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "s" * 40)


def _sent(httpx_mock, vk, body: Any, mode: str = "STRUCTURAL_TAG", path: str = ROUTES["openai chat"]) -> Any:
    httpx_mock.add_response(method="POST", json={"choices": []})
    response = client.post(path, headers={**vk, "X-Shield-Masking-Mode": mode}, content=json.dumps(body))
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)


def _left(sent: Any) -> set[str]:
    text = json.dumps(sent, ensure_ascii=False)
    return {value for value in VALUES if value in text}


@pytest.mark.parametrize("name", ORDINARY)
def test_an_ordinary_body_of_a_provider_gives_the_same_result(httpx_mock, vk, name):
    request_format, body = ORDINARY[name]
    plain = _sent(httpx_mock, vk, body, path=ROUTES[request_format])
    assert _sent(httpx_mock, vk, {**body, **VERSION}, path=ROUTES[request_format]) == {**plain, **VERSION}


@pytest.mark.parametrize("name", BODIES)
def test_a_body_gives_the_same_result(httpx_mock, vk, monkeypatch, name):
    team = CompiledProfile(
        name="own", tier1_patterns=[*pii_engine.get_profile("x").tier1_patterns, ("TEAM", re.compile("team-[a-z]{4}"))],
        tier3_ner_entities=set(),
    )
    monkeypatch.setattr(pii_engine, "get_profile", lambda _key: team)
    plain = _sent(httpx_mock, vk, BODIES[name])
    # A conversation in a field of no known name is data, and its participant names are not looked for.
    assert _left(plain) <= ({NAME} if name.startswith("conversation in") else set())
    assert _sent(httpx_mock, vk, {**BODIES[name], **VERSION}) == {**plain, **VERSION}


@pytest.mark.parametrize("deep", [True, False])
@pytest.mark.parametrize("name", [name for name in BODIES if name != "team code"])
def test_a_body_gives_the_same_result_on_the_other_routes(httpx_mock, vk, monkeypatch, name, deep):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", deep)
    results = []
    for body in (BODIES[name], {**BODIES[name], **VERSION}):
        httpx_mock.add_response(method="PUT", json={})
        assert client.put(ROUTES["openai chat"], headers=vk, content=json.dumps(body)).status_code == 200
        listener = request_scan.scan_request_sync(
            route=request_scan.ROUTE_EXT_PROC, path=ROUTES["openai chat"], raw_body=json.dumps(body).encode(),
            vault=Vault(synthetic=False),
        )
        results.append((json.loads(httpx_mock.get_requests()[-1].content), json.loads(listener.content)))
    plain, versioned = results
    assert versioned == tuple({**sent, **VERSION} for sent in plain)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", [name for name in BODIES if name != "team code"])
def test_a_body_is_read_in_full_with_the_deep_walk_off(httpx_mock, vk, monkeypatch, name, mode):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    assert _left(_sent(httpx_mock, vk, {**BODIES[name], **VERSION}, mode)) == set()


@pytest.mark.parametrize("deep", [True, False])
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("member", ["params", "result", "error"])
def test_every_field_of_a_message_is_read(httpx_mock, vk, monkeypatch, mode, deep, member):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", deep)
    body = {**VERSION, "id": 1, member: {"arguments": {"to": EMAIL, "card": CARD, "list": [EMAIL]}}}
    if member == "params":
        body["method"] = "tools/call"
    assert _left(_sent(httpx_mock, vk, body, mode)) == set()


def test_a_conversation_in_a_message_is_read_as_a_conversation_with_the_deep_walk_off(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    body = {**VERSION, "id": 1, "method": "sampling/createMessage", "params": {**TALK, "metadata": {"password": SECRET}}}
    assert _left(_sent(httpx_mock, vk, body, "SCRUB")) == set()


def test_the_deep_walk_setting_still_holds_for_every_other_body(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    body = {"model": "m", "messages": [], "metadata": {"to": EMAIL}, "extra_body": {"note": {"to": EMAIL}}}
    assert _sent(httpx_mock, vk, body) == body


def test_the_next_body_in_the_same_context_follows_the_deep_walk_setting(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    body = {"model": "m", "metadata": {"to": EMAIL}}
    first = request_scan._scan_post_object(
        {**body, **VERSION}, Vault(synthetic=False), None, "v", None, None, None, "openai").body
    assert _left(first) == set()
    assert pii_engine.redact_payload(body, Vault(synthetic=False)) == body


def test_a_conversation_in_an_unknown_field_is_data_with_the_deep_walk_on(httpx_mock, vk):
    body = {**CHAT, "messages": [], "job": {"runs": [TALK]}}
    for sent in (body, {**body, **VERSION}):
        assert _sent(httpx_mock, vk, sent) == sent


def test_a_schema_holds_no_conversation(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_DEEP_PAYLOAD_REDACTION", False)
    schema = {**TALK, "password": SECRET}
    for body in ({"response_format": schema}, {"job": {"response_format": schema}}):
        assert SECRET not in _left(_sent(httpx_mock, vk, {"model": "m", **body, **VERSION}))


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("session", [{}, {"X-Session-ID": "s-shape"}])
def test_the_reply_to_a_body_gets_its_values_back(httpx_mock, vk, stream, session):
    def echo(request: httpx.Request) -> httpx.Response:
        text = json.loads(request.content)["messages"][-1]["content"]
        assert EMAIL not in text
        if not stream:
            return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": text}}]})
        parts = [json.dumps({"choices": [{"index": 0, "delta": {"content": part}}]}) for part in re.findall(".{1,3}", text)]
        events = "".join(f"data: {part}\n\n" for part in [*parts, "[DONE]"])
        return httpx.Response(200, text=events, headers={"content-type": "text/event-stream"})

    httpx_mock.add_callback(echo)
    body = {**CHAT, **VERSION, "stream": stream}
    reply = client.post(ROUTES["openai chat"], headers={**vk, **session}, content=json.dumps(body))
    if stream:
        events = [json.loads(line[6:]) for line in reply.text.splitlines() if line.startswith("data: {")]
        text = "".join(event["choices"][0]["delta"].get("content", "") for event in events)
    else:
        text = reply.json()["choices"][0]["message"]["content"]
    assert text == f"mail {EMAIL}"
