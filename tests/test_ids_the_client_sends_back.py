"""An id the provider issued is sent back to it as the client wrote it.

A Responses request names the reply before it, a conversation, a file store. OpenAI-compatible servers
make these ids long and random, and to the detector for long random strings that is a key. The id is
left as sent only at the place the API defines (the ID rows of request_walk.FORMAT_PLACES), and only
when no other detector finds anything in it.
"""

from __future__ import annotations

import json
import random
import re
import string
import uuid
from typing import Any, Callable, Dict

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.request_walk import request_format
from llm_shield_proxy.engines.vault import Vault

LETTERS = string.ascii_letters + string.digits
RESPONSES, MESSAGES, BATCHES = "/v1/responses", "/v1/messages", "/v1/messages/batches"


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


@every_label
@pytest.mark.parametrize(("name", "where"), FIELD_AND_LABEL)
def test_a_value_the_request_labels_is_replaced_in_the_field_too(name, where, said):
    value, label = SAID[said]
    route, build = FIELDS[name]
    field = {key: part for key, part in build(value).items() if key not in ("input", "messages")}
    text = LABELLED[where][1](label.format(value))
    for body in ({**text, **field}, {**field, **text}):  # the label before the field, and after it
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
