"""An id the provider issued is sent back to it as the client wrote it.

A Responses request names the reply before it, a conversation, a file store. OpenAI-compatible servers
make these ids long and random, and to the detector for long random strings that is a key. The id is
left as sent only at the place the API defines (the ID rows of request_walk.FORMAT_PLACES), and only
when no other detector finds anything in it.
"""

from __future__ import annotations

import base64
import json
import random
import re
import string
import uuid
from typing import Any, Callable, Dict, Iterator, Tuple

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import request_walk
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.request_walk import request_format
from llm_shield_proxy.engines.vault import Vault

LETTERS = string.ascii_letters + string.digits
RESPONSES, MESSAGES, BATCHES = "/v1/responses", "/v1/messages", "/v1/messages/batches"
GEMINI, CONVERSE = "/v1beta/models/g:generateContent", "/model/us.anthropic.claude-v1:0/converse"


def _uuid(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


FORMS: Dict[str, Callable[[random.Random], str]] = {
    "24 letters and digits": lambda rng: "resp_" + "".join(rng.choices(LETTERS, k=24)),
    "48 letters and digits": lambda rng: "resp_" + "".join(rng.choices(LETTERS, k=48)),
    "uuid": lambda rng: "resp_" + _uuid(rng),
    "bare uuid": _uuid,
    "hex": lambda rng: "resp_" + "".join(rng.choices("0123456789abcdef", k=48)),
}
# Long enough that the detector for long random strings finds it anywhere else.
LONG = FORMS["48 letters and digits"](random.Random(1))


def _batch(*items: Dict[str, Any]) -> Dict[str, Any]:
    return {"requests": [{"custom_id": f"item-{at}", "params": {"messages": [], **item}} for at, item in enumerate(items)]}


def _tool(**fields: Any) -> Dict[str, Any]:
    return {"input": "hi", "tools": [fields]}


def _said(block: Dict[str, Any]) -> Dict[str, Any]:
    return {"messages": [{"role": "assistant", "content": [block]}]}


def _use(**fields: Any) -> Dict[str, Any]:
    return {"type": "tool_use", "id": "t", "name": "f", "input": {}, **fields}


def _cited(sent: str) -> Dict[str, Any]:
    source = {"type": "web_search_result_location", "url": "https://www.example.org/a", "encrypted_index": sent}
    return {"type": "text", "text": "Mild.", "citations": [source]}


FIELDS: Dict[str, Any] = {
    "previous_response_id": (RESPONSES, lambda sent: {"input": "hi", "previous_response_id": sent}),
    "conversation": (RESPONSES, lambda sent: {"input": "hi", "conversation": sent}),
    "conversation.id": (RESPONSES, lambda sent: {"input": "hi", "conversation": {"id": sent}}),
    "vector_store_ids": (RESPONSES, lambda sent: _tool(type="file_search", vector_store_ids=[sent])),
    "container of a tool": (RESPONSES, lambda sent: _tool(type="code_interpreter", container=sent)),
    "file_ids of a container": (
        RESPONSES, lambda sent: _tool(type="code_interpreter", container={"type": "auto", "file_ids": [sent]})),
    "container": (MESSAGES, lambda sent: {"messages": [], "container": sent}),
    "container.id": (MESSAGES, lambda sent: {"messages": [], "container": {"id": sent}}),
    "container in a batch": (BATCHES, lambda sent: _batch({"container": sent})),
    "container.id in a batch": (BATCHES, lambda sent: _batch({"container": {"id": sent}})),
    "skill_id": (MESSAGES, lambda sent: {"messages": [], "container": {"skills": [{"type": "custom", "skill_id": sent}]}}),
    "tool_id of a caller": (MESSAGES, lambda sent: _said(_use(caller={"type": "code_execution_20260120", "tool_id": sent}))),
    "tool_use in a batch": (BATCHES, lambda sent: _batch(_said(_use(id=sent)))),
    "tool_result in a batch": (BATCHES, lambda sent: _batch(_said({"type": "tool_result", "tool_use_id": sent, "content": "ok"}))),
    "encrypted_index": (MESSAGES, lambda sent: _said(_cited(sent))),
    "encrypted_index in a batch": (BATCHES, lambda sent: _batch(_said(_cited(sent)))),
    "encrypted_index in a tool result": (
        MESSAGES, lambda sent: _said({"type": "tool_result", "tool_use_id": "t", "content": [_cited(sent)]})),
    "container of a shell tool": (
        RESPONSES, lambda sent: _tool(type="shell", environment={"type": "container_reference", "container_id": sent})),
    "tunnel_id": (RESPONSES, lambda sent: _tool(type="mcp", server_label="s", tunnel_id=sent)),
    "container of a listed tool": (
        RESPONSES, lambda sent: {"input": [{"type": "additional_tools", "tools": [{"type": "code_interpreter", "container": sent}]}]}),
    "items of a conversation": (
        "/v1/conversations/conv_1/items",
        lambda sent: {"items": [{"type": "function_call_output", "call_id": sent, "output": "ok"}]}),
    "vector store file_id": ("/v1/vector_stores/vs_1/files", lambda sent: {"file_id": sent}),
    "vector store file_ids": ("/v1/vector_stores", lambda sent: {"name": "Docs", "file_ids": [sent]}),
    "input_file_id": ("/v1/batches", lambda sent: {"input_file_id": sent}),
    "training_file": ("/v1/fine_tuning/jobs", lambda sent: {"training_file": sent}),
    "assistant_id": ("/v1/threads/thread_1/runs", lambda sent: {"assistant_id": sent}),
    "assistant_id with a thread": ("/v1/threads/runs", lambda sent: {"assistant_id": sent}),
    "file_ids of an assistant": (
        "/v1/assistants", lambda sent: {"tool_resources": {"code_interpreter": {"file_ids": [sent]}}}),
    "tool_outputs": (
        "/v1/threads/thread_1/runs/run_1/submit_tool_outputs", lambda sent: {"tool_outputs": [{"tool_call_id": sent}]}),
    "cachedContent": (GEMINI, lambda sent: {"contents": [], "cachedContent": sent}),
    "cached_content": (GEMINI, lambda sent: {"contents": [], "cached_content": sent}),
    "functionCall": (GEMINI, lambda sent: {"contents": [{"parts": [{"functionCall": {"id": sent, "name": "f"}}]}]}),
    "previous_interaction_id": ("/v1beta/interactions", lambda sent: {"input": "hi", "previous_interaction_id": sent}),
    "toolUseId": (CONVERSE, lambda sent: _said({"toolUse": {"toolUseId": sent, "name": "f", "input": {}}})),
    "toolUseId of a result": (CONVERSE, lambda sent: _said({"toolResult": {"toolUseId": sent, "content": []}})),
}
every_field = pytest.mark.parametrize("name", FIELDS)


def _walked(route: str, body: Dict[str, Any]) -> Dict[str, Any]:
    return pii_engine.redact_payload(body, Vault(), request_format=request_format(route))


@every_field
@pytest.mark.parametrize("form", FORMS)
def test_an_id_is_sent_as_written(name, form):
    (route, build), rng = FIELDS[name], random.Random(f"{name} {form}")
    for _ in range(100):
        body = build(FORMS[form](rng))
        assert _walked(route, body) == body


@every_field
@pytest.mark.parametrize("value", [
    "marta.kowalczyk@corp-mail.org", "resp_marta.kowalczyk@corp-mail.org", "415-555-0132", "4111111111111111",
    f"api_key={LONG[5:]}", f"api key: {LONG[5:]}", f"sk-proj-{LONG[5:]}", f"the id is {LONG}",
], ids=["address", "address in an id", "phone", "card", "labelled key", "labelled key, spaced", "provider key", "words"])  # fmt: skip
def test_any_other_value_in_the_field_is_still_replaced(name, value):
    route, build = FIELDS[name]
    assert value not in json.dumps(_walked(route, build(value)))


# Where a request can say what the value in the field is. Each takes the text that says it.
LABELLED: Dict[str, Any] = {
    "input": (RESPONSES, lambda text: {"input": text}),
    "text part": (RESPONSES, lambda text: {"input": [{"role": "user", "content": [{"type": "input_text", "text": text}]}]}),
    "tool arguments": (
        RESPONSES, lambda text: {"input": [{"type": "function_call", "call_id": "c", "name": "f", "arguments": text}]}),
    "tool output": (RESPONSES, lambda text: {"input": [{"type": "function_call_output", "call_id": "c", "output": text}]}),
    "instructions": (RESPONSES, lambda text: {"input": "hi", "instructions": text}),
    "metadata": (RESPONSES, lambda text: {"input": "hi", "metadata": {"note": text}}),
    "message": (MESSAGES, lambda text: {"messages": [{"role": "user", "content": text}]}),
    "system": (MESSAGES, lambda text: {"messages": [], "system": text}),
    "tool input": (
        MESSAGES,
        lambda text: {"messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "f", "input": {"q": text}}]}]},
    ),
}  # fmt: skip
SAID = {
    "key": (LONG[5:], "my api key is {}"),
    "key, equals": (LONG[5:], "api_key={}"),
    "short key": ("hunter2-Blue!", "api_key={}"),
    "password": ("hunter2-Blue!", "password: {}"),
    "uuid": (_uuid(random.Random(3)), "api_key={}"),
}
every_label = pytest.mark.parametrize("said", SAID)
FIELD_AND_LABEL = [
    (name, where) for name, (route, _) in FIELDS.items() for where, (own, _) in LABELLED.items() if own == route
]


def _joined(first: Dict[str, Any], then: Dict[str, Any]) -> Dict[str, Any]:
    """One request with the fields of both, and the turns of both."""
    body = {**first, **then}
    for key in {"input", "messages"} & first.keys() & then.keys():
        turns = [[{"role": "user", "content": part}] if isinstance(part, str) else part for part in (first[key], then[key])]
        body[key] = [turn for part in turns for turn in part]
    return body


@every_label
@pytest.mark.parametrize(("name", "where"), FIELD_AND_LABEL)
def test_a_value_the_request_labels_is_replaced_in_the_field_too(name, where, said):
    value, label = SAID[said]
    route, build = FIELDS[name]
    field, text = build(value), LABELLED[where][1](label.format(value))
    for body in (_joined(text, field), _joined(field, text)):  # the label before the field, and after it
        sent = json.dumps(
            pii_engine.redact_payload(body, Vault(synthetic=False), request_format=request_format(route)))
        stand_ins = re.findall(r"\[[A-Z_]+_\d+\]", sent)
        # The application's own instructions are one-way: a value there has a stand-in of its own.
        kinds = 2 if where in ("instructions", "system") else 1
        assert value not in sent and (len(stand_ins), len(set(stand_ins))) == (2, kinds), sent


@every_label
@pytest.mark.parametrize("build", [lambda sent: {"container": sent}, lambda sent: {"container": {"id": sent}}],
                         ids=["container", "container.id"])  # fmt: skip
def test_a_value_labelled_in_a_batch_is_replaced_in_the_field_too(build, said):
    """In the same item or in another one: a batch is one request, and its values are known in all of it."""
    value, label = SAID[said]
    field, text = build(value), {"messages": [{"role": "user", "content": label.format(value)}]}
    for items in ([{**field, **text}], [{**text, **field}], [field, text], [text, field]):
        sent = json.dumps(
            pii_engine.redact_payload(_batch(*items), Vault(synthetic=False), request_format=request_format(BATCHES)))
        stand_ins = re.findall(r"\[[A-Z_]+_\d+\]", sent)
        assert value not in sent and len(stand_ins) == 2 and len(set(stand_ins)) == 1, sent


@every_label
@every_field
def test_a_value_labelled_in_an_earlier_turn_is_replaced_in_the_field_too(name, said):
    (value, label), (route, build), vault = SAID[said], FIELDS[name], Vault(synthetic=False)
    first = {"messages": [{"role": "user", "content": label.format(value)}]}
    pii_engine.redact_payload(first, vault, request_format=request_format(route))
    [stand_in] = vault.token_to_original
    sent = pii_engine.redact_payload(build(value), vault, request_format=request_format(route))
    assert sent == build(stand_in)


@every_field
def test_an_id_that_nothing_else_holds_is_kept_beside_other_values(name):
    route, build = FIELDS[name]
    body = {**build(LONG), "metadata": {"note": "password: hunter2-Blue!"}}
    sent = _walked(route, body)
    assert "hunter2" not in json.dumps(sent) and {**sent, "metadata": 0} == {**body, "metadata": 0}


def test_a_string_too_long_for_an_id_is_read_as_text():
    body = {"input": "hi", "previous_response_id": "".join(random.Random(2).choices(LETTERS, k=2000))}
    assert _walked(RESPONSES, body) != body


HOLDER = {"previous_response_id": LONG, "conversation": LONG, "vector_store_ids": [LONG], "container": LONG}


@pytest.mark.parametrize("body", [
    {"input": json.dumps(HOLDER)},
    {"input": [{"role": "user", "content": [{"type": "input_text", "text": json.dumps(HOLDER)}]}]},
    {"input": [{"type": "function_call", "call_id": "c", "name": "f", "arguments": json.dumps(HOLDER)}]},
    {"input": [{"type": "function_call", "call_id": "c", "name": "f", "arguments": HOLDER}]},
    {"input": [{"type": "function_call_output", "call_id": "c", "output": json.dumps(HOLDER)}]},
    {"input": [{"role": "user", "content": "hi", **HOLDER}]},
    {"input": "hi", "metadata": HOLDER},
    {"input": "hi", "conversation": {"note": HOLDER}},
    {"input": "hi", "tools": [{"type": "function", "name": "f", "parameters": {"default": HOLDER}}]},
], ids=["input", "text part", "arguments", "arguments object", "output", "item", "metadata", "conversation", "tool"])  # fmt: skip
def test_the_same_name_anywhere_else_is_scanned(body):
    assert LONG not in json.dumps(_walked(RESPONSES, body))


def test_a_route_that_does_not_define_the_field_scans_it():
    body = {"messages": [], "previous_response_id": LONG}
    for route in ("/v1/chat/completions", MESSAGES, "/v1/some/resource"):
        assert LONG not in json.dumps(_walked(route, body)), route


def test_the_provider_gets_the_id_through_the_app(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.openai.com")
    httpx_mock.add_response(method="POST", json={"output": []})
    body = {"model": "m", "input": "Write to marta.kowalczyk@corp-mail.org", "previous_response_id": LONG}
    headers = {"Authorization": "Bearer sk-" + "proj-" + "clientkey0123456789abcdefghij"}
    reply = TestClient(app).post(RESPONSES, headers=headers, json=body)
    assert reply.status_code == 200, reply.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)
    assert sent["previous_response_id"] == LONG and "marta" not in sent["input"]


SEALED: Dict[str, Any] = {
    **{name: FIELDS[name] for name in ("encrypted_index", "encrypted_index in a batch", "encrypted_index in a tool result")},
    "signature in a batch": (
        BATCHES, lambda sent: _batch(_said({"type": "thinking", "thinking": "Mild.", "signature": sent}))),
    "redacted thinking in a batch": (BATCHES, lambda sent: _batch(_said({"type": "redacted_thinking", "data": sent}))),
    "reasoning of a conversation": (
        "/v1/conversations", lambda sent: {"items": [{"type": "reasoning", "summary": [], "encrypted_content": sent}]}),
    "signature in Converse": (
        CONVERSE, lambda sent: _said({"reasoningContent": {"reasoningText": {"text": "Mild.", "signature": sent}}})),
}


@pytest.mark.parametrize("name", SEALED)
def test_a_value_the_provider_sealed_is_sent_as_written(name):
    (route, build), rng = SEALED[name], random.Random(name)
    head = bytes.fromhex("128f010a2a08021801")
    for _ in range(100):
        inner = head + b'"$' + _uuid(rng).encode() + rng.randbytes(96)  # as Anthropic writes it: a UUID among random bytes
        body = build(base64.b64encode(rng.choice((inner, head + rng.randbytes(131), rng.randbytes(700)))).decode())
        assert _walked(route, body) == body


def _changed_tool(definition: Dict[str, Any]) -> Dict[str, Any]:
    return {"input": [{"type": "configuration_update", "tools": {"add": [{"definition": definition}], "replace": [{"definition": definition}]}}]}


# The token the client gives the provider for a remote MCP server.
_MCP = {"type": "mcp", "server_label": "crm", "server_url": "https://mcp.example.com/mcp"}
CREDENTIALS: Dict[str, Any] = {
    "authorization": (RESPONSES, lambda sent: _tool(**_MCP, authorization=sent)),
    "Authorization header": (RESPONSES, lambda sent: _tool(**_MCP, headers={"Authorization": f"Bearer {sent}"})),
    "X-Api-Key header": (RESPONSES, lambda sent: _tool(**_MCP, headers={"X-Api-Key": sent})),
    "a listed tool": (
        RESPONSES, lambda sent: {"input": [{"type": "additional_tools", "tools": [{**_MCP, "authorization": sent}]}]}),
    "a changed tool": (RESPONSES, lambda sent: _changed_tool({**_MCP, "authorization": sent})),
    "authorization_token": (
        MESSAGES, lambda sent: {"messages": [], "mcp_servers": [{"type": "url", "name": "crm", "authorization_token": sent}]}),
    "authorization_token in a batch": (
        BATCHES, lambda sent: _batch({"mcp_servers": [{"type": "url", "name": "crm", "authorization_token": sent}]})),
}
every_credential = pytest.mark.parametrize("name", CREDENTIALS)


@every_credential
@pytest.mark.parametrize("sent", [LONG, f"sk-proj-{LONG[5:]}", "hunter2-Blue!"], ids=["random", "provider key", "short"])
def test_the_token_for_an_mcp_server_is_sent_as_written(name, sent):
    route, build = CREDENTIALS[name]
    assert _walked(route, build(sent)) == build(sent)


@every_credential
def test_the_same_token_in_a_text_is_replaced(name):
    route, build = CREDENTIALS[name]
    body = {**build(LONG), "metadata": {"note": f"api_key={LONG}"}}
    sent = _walked(route, body)
    assert LONG not in json.dumps(sent["metadata"]) and {**sent, "metadata": 0} == {**body, "metadata": 0}


def test_other_headers_and_fields_of_an_mcp_tool_are_scanned():
    tool = {**_MCP, "headers": {"X-User": "marta.kowalczyk@corp-mail.org"}, "server_description": f"api_key={LONG}"}
    sent = json.dumps(_walked(RESPONSES, _tool(**tool)))
    assert "marta" not in sent and LONG not in sent


@pytest.mark.parametrize("kind", ["function", "custom", None, ["mcp"]])
def test_a_token_in_a_changed_tool_of_another_type_is_scanned(kind):
    tool = {"type": kind, "name": "f", "authorization": LONG, "headers": {"Authorization": f"Bearer {LONG}"}, "container": LONG}
    assert LONG not in json.dumps(_walked(RESPONSES, _changed_tool(tool)))


FIELD_NAMES = {
    "file_id": LONG, "encrypted_index": LONG, "toolUseId": LONG, "cachedContent": LONG, "authorization": LONG,
    "authorization_token": LONG, "headers": {"Authorization": LONG}, "container": {"skills": [{"skill_id": LONG}]},
    "citations": [{"type": "web_search_result_location", "encrypted_index": LONG}],
}


@pytest.mark.parametrize(("route", "body"), [
    (MESSAGES, _said({"type": "text", "text": json.dumps(FIELD_NAMES)})),
    (MESSAGES, _said(_use(input=FIELD_NAMES))),
    (MESSAGES, _said({"type": "tool_result", "tool_use_id": "t", "content": json.dumps(FIELD_NAMES)})),
    (MESSAGES, {"messages": [], "metadata": {"note": FIELD_NAMES}}),
    (BATCHES, _batch(_said(_use(input=FIELD_NAMES)))),
    (RESPONSES, _tool(type="function", name="f", parameters={"default": FIELD_NAMES}, authorization=LONG)),
    (GEMINI, {"contents": [{"parts": [{"functionResponse": {"name": "f", "response": FIELD_NAMES}}]}]}),
    (CONVERSE, _said({"toolUse": {"toolUseId": "t", "name": "f", "input": {**FIELD_NAMES, "file_id": 1}}})),
    ("/v1/vector_stores", {"metadata": FIELD_NAMES, "name": LONG}),
], ids=["text", "tool input", "tool result", "metadata", "batch input", "function tool", "gemini result", "converse input", "store"])  # fmt: skip
def test_the_new_names_anywhere_else_are_scanned(route, body):
    assert LONG not in json.dumps(_walked(route, body))


def _places(place: Any, path: str = "") -> Iterator[Tuple[str, str]]:
    """(kind, path) of every id and sealed value at or below `place`."""
    if place.kind in (request_walk.ID, request_walk.SEALED):
        yield place.kind, path
    for key, below in place.fields.items():
        yield from _places(below, f"{path}.{key}".lstrip("."))
    steps = [("[]", place.items), *((f"[{k}]", b) for k, b in place.typed_items.items()), *((f"({k})", b) for k, b in place.typed.items())]
    for step, below in steps:
        yield from _places(below, path + step) if below else ()


def _at(path: str, value: Any) -> Any:
    for step in reversed(re.findall(r"\[[^\]]*\]|\([^)]*\)|[^.\[\]()]+", path)):
        if step.startswith("("):
            value = {"type": step[1:-1], **value}
        elif step.startswith("["):
            value = [value if step == "[]" else {"type": step[1:-1], **value}]
        else:
            value = {step: value}
    return value


@pytest.mark.parametrize("name", request_walk.BODIES)
def test_no_place_of_the_table_lets_a_known_kind_of_value_through(name):
    """At each id and sealed place of each format, also those that no case above names."""
    values = ["marta.kowalczyk@corp-mail.org", "4111 1111 1111 1111", f"sk-proj-{LONG[5:]}"]
    for _, path in set(_places(request_walk.BODIES[name])):
        for value in values:
            assert value not in json.dumps(pii_engine.redact_payload(_at(path, value), Vault(), request_format=name)), path


def test_no_place_is_inside_data_of_the_caller_or_of_a_tool():
    free = re.compile(
        r"(?:^|\.)(?:metadata|arguments|args|response|parameters|text|functionCall\.args)(?:[.\[]|$)|content(?:\[\w*\])+\.input[.\[]|toolUse\.input")
    found = [path for body in request_walk.BODIES.values() for _, path in _places(body)]
    assert len(found) > 500 and [path for path in found if free.search(path)] == []
