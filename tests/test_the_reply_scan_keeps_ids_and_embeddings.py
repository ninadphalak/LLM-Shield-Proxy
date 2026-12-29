"""Reply scanning (ENABLE_RESPONSE_PII_REDACTION) keeps the provider's ids, embeddings and pictures.

A client sends an id such as `call_id` back on its next request. To the detector for long random
strings it looks like a key. Every other detector still reads it, because JSON the model wrote can
have the shape of a provider's object. An embedding, and a picture of the images endpoint, is kept
by the route the client called.
"""

from __future__ import annotations

import base64
import json
import random
import string
import uuid
from typing import Any, Callable, Dict

import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.grpc_service import _restore_whole_reply
from llm_shield_proxy.api.main import _redact_v3_model_originated_tree, app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.streaming.provider_values import _RESOURCES
from llm_shield_proxy.streaming.streaming import (
    SSERehydrationBuffer,
    _redact_sibling_strings,
    _SiblingPathTails,
    redact_model_originated_text,
    redact_model_originated_tree,
)

GATEWAY = "https://llm-gateway.example.net"
EMAIL = "marta.kowalczyk@example.org"
# 256 numbers of 32 bits. By chance long base64 also holds the shape of a known key, and readable text.
VECTOR = base64.b64encode(random.Random(5).randbytes(1024)).decode()
VECTOR = VECTOR[:400] + "/" + "AK" + "IA" + "Q7RZ" * 4 + "/" + VECTOR[400:]


def _id_that_looks_like_a_key(prefix: str, length: int) -> str:
    """The detectors take about one id in three for a key: the first such one."""
    letters = random.Random(11)
    while True:
        made = prefix + "".join(letters.choices(string.ascii_letters + string.digits, k=length))
        if redact_model_originated_text(made, Vault()) != made:
            return made


UUID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
CALL = _id_that_looks_like_a_key("call_", 24)
SERVER_CALL = _id_that_looks_like_a_key("srvtoolu_01", 22)
SAMPLES = (CALL, SERVER_CALL)

INDEX = base64.b64encode(random.Random(5).randbytes(150)).decode()


def _response(*items: Any) -> Dict[str, Any]:
    return {"id": "resp_1", "object": "response", "output": list(items)}


def _text(kind: str, **more: Any) -> Dict[str, Any]:
    return {"type": kind, "text": "ok", **more}


# One reply of a provider for each place of an id, around the id.
FIELDS: Dict[str, Callable[[str], Any]] = {
    "function_call.call_id": lambda v: _response({"type": "function_call", "call_id": v, "arguments": "{}"}),
    "computer_call.call_id": lambda v: _response({"type": "computer_call", "call_id": v}),
    "call_id of a compacted response": lambda v: {
        "object": "response.compaction", "output": [{"type": "function_call", "call_id": v}]
    },
    "function_call_output.call_id": lambda v: {
        "object": "list", "data": [{"type": "function_call_output", "call_id": v}], "has_more": False, "first_id": v, "last_id": v
    },
    "call_id of an event": lambda v: {
        "type": "response.output_item.added", "output_index": 0, "item": {"type": "function_call", "call_id": v}
    },
    "call_id of the last event": lambda v: {
        "type": "response.completed", "response": _response({"type": "function_call", "call_id": v})
    },
    "item_id": lambda v: {"type": "response.output_text.done", "item_id": v, "text": "ok"},
    "tool_call_id": lambda v: {"object": "list", "data": [{"role": "tool", "tool_call_id": v, "content": "ok"}]},
    "tool_use_id": lambda v: {"type": "message", "content": [{"type": "web_search_tool_result", "tool_use_id": v}]},
    "tool_use_id of an event": lambda v: {
        "type": "content_block_start", "index": 0, "content_block": {"type": "mcp_tool_result", "tool_use_id": v}
    },
    "caller.tool_id": lambda v: {"type": "message", "content": [
        {"type": "tool_use", "id": "toolu_1", "input": {}, "caller": {"type": "code_execution_20250825", "tool_id": v}}
    ]},
    "encrypted_index": lambda v: {"type": "message", "content": [
        _text("text", citations=[{"type": "web_search_result_location", "encrypted_index": v}])
    ]},
    "code execution file": lambda v: {"type": "message", "content": [{
        "type": "bash_code_execution_tool_result", "tool_use_id": v,
        "content": {"type": "bash_code_execution_result", "content": [{"type": "bash_code_execution_output", "file_id": v}]},
    }]},
    "toolUse.toolUseId": lambda v: {
        "output": {"message": {"role": "assistant", "content": [{"toolUse": {"toolUseId": v, "name": "f", "input": {}}}]}}
    },
    "batch files": lambda v: {"object": "batch", "input_file_id": v, "output_file_id": v, "error_file_id": v},
    "fine-tuning files": lambda v: {
        "object": "fine_tuning.job", "training_file": v, "validation_file": v, "result_files": [v]
    },
    "run ids": lambda v: {"object": "thread.run", "thread_id": v, "assistant_id": v},
    "run step ids": lambda v: {
        "object": "thread.run.step", "thread_id": v, "assistant_id": v, "run_id": v,
        "step_details": {"type": "message_creation", "message_creation": {"message_id": v}},
    },
    "thread message ids": lambda v: {"object": "list", "data": [{
        "object": "thread.message", "thread_id": v, "assistant_id": v, "run_id": v, "attachments": [{"file_id": v}],
        "content": [
            {"type": "image_file", "image_file": {"file_id": v}},
            {"type": "text", "text": {"value": "ok", "annotations": [
                {"type": "file_citation", "file_citation": {"file_id": v}}, {"type": "file_path", "file_path": {"file_id": v}},
            ]}},
        ],
    }]},
    "thread message event": lambda v: {
        "object": "thread.message.delta", "delta": {"content": [{"type": "image_file", "image_file": {"file_id": v}}]}
    },
    "vector store files": lambda v: {"object": "list", "data": [{"object": "vector_store.file", "vector_store_id": v}]},
    "vector store file batch": lambda v: {"object": "vector_store.file_batch", "vector_store_id": v},
    "page ends": lambda v: {"data": [], "has_more": True, "first_id": v, "last_id": v},
    "citations": lambda v: _response({"type": "message", "content": [_text("output_text", annotations=[
        {"type": "file_citation", "file_id": v}, {"type": "container_file_citation", "container_id": v, "file_id": v},
    ])]}),
    "citation of an event": lambda v: {
        "type": "response.output_text.annotation.added", "item_id": v, "annotation": {"type": "file_citation", "file_id": v}
    },
    "file search result": lambda v: _response({"type": "file_search_call", "results": [{"file_id": v, "score": 1}]}),
}
# The keys that hold JSON the model or a tool wrote, written out: a key taken from the code fails here.
WRITTEN = (
    "input", "args", "arguments", "parameters", "partialArgs", "parsed", "structuredContent", "json",
    "functionResponse", "function_response", "metadata",
)
# Other places where JSON the model wrote can arrive decoded. No list of keys can name them all.
DECODED: Dict[str, Callable[[Any], Any]] = {
    "root": lambda o: o,
    "content": lambda o: {"choices": [{"index": 0, "message": {"role": "assistant", "content": o}}]},
    "content list": lambda o: {"choices": [{"index": 0, "message": {"role": "assistant", "content": [o]}}]},
    "result": lambda o: {"jsonrpc": "2.0", "id": 1, "result": o},
    "result.response": lambda o: {"success": True, "result": {"response": o}},
    "output": lambda o: {"id": "p", "status": "succeeded", "output": o},
    "data part": lambda o: {"result": {"artifacts": [{"parts": [{"kind": "data", "data": o}]}]}},
    "env": lambda o: {"output": [{"type": "local_shell_call", "action": {"type": "exec", "env": o}}]},
    "outputs": lambda o: {"tool_results": [{"outputs": [o]}]},
}
# (what the model wrote, the part of it that must not be in the reply)
VALUES = {
    "e-mail": (EMAIL, EMAIL),
    "phone": ("+1 415 555 0132", "555 0132"),
    "ssn": ("536-22-8145", "22-8145"),
    "card": ("4111 1111 1111 1111", "1111 1111"),
    "sentence": (f"write to {EMAIL} please", EMAIL),
    "key": ("sk-proj-" + "aB3dE5fG7hJ9" * 3, "aB3dE5fG7hJ9"),
    "encoded text": (base64.b64encode(f"Write to {EMAIL} about it. ".encode() * 5).decode(), "V3JpdGUgdG8g"),
    "beside a UUID": (f"{UUID} {EMAIL}", EMAIL),
    "e-mail with a UUID": (f"reply+{UUID}@example.com", "@example.com"),
    "host with a UUID": (f"anna@{UUID}.example.com", "anna@"),
    "password": (f"password: {UUID}", UUID),
    "api key": (f"api_key={UUID}", UUID),
    "UUID of digits": ("12345678-1234-1234-1234-123456789012", "1234-123456789012"),
    "not UTF-8": (base64.b64encode(f"Write to {EMAIL} about it. ".encode() * 5 + b"\xff").decode(), "V3JpdGUgdG8g"),
    "digit run": ("4155550132" * 13, "4155550132"),
}
fields = pytest.mark.parametrize("reply_with", FIELDS.values(), ids=FIELDS)


def _swept(event: Any, tails: Any = None) -> Any:
    return _redact_sibling_strings(event, SSERehydrationBuffer(Vault()), skip_content=False, tails=tails)


WALKS: Dict[str, Callable[[Any], Any]] = {
    "whole": lambda reply: redact_model_originated_tree(reply, Vault()),
    "streamed": _swept,
    "json-rpc": lambda reply: _redact_v3_model_originated_tree(reply, Vault()),
}
# A JSON-RPC reply carries an agent's or a tool's data: nothing in it is taken for a provider's id.
kept = pytest.mark.parametrize("walk", [WALKS["whole"], WALKS["streamed"]], ids=["whole", "streamed"])


def test_the_samples_look_like_keys_to_the_detectors():
    assert all(redact_model_originated_text(sample, Vault()) != sample for sample in SAMPLES)


@fields
@kept
def test_a_provider_field_comes_back_as_sent(reply_with, walk):
    for sample in SAMPLES:
        reply = reply_with(sample)
        assert walk(reply) == reply


@fields
def test_a_provider_field_comes_back_as_sent_in_every_event_of_a_stream(reply_with):
    tails = _SiblingPathTails()
    for sample in SAMPLES * 2:
        event = reply_with(sample)
        assert _swept(event, tails) == event


@fields
@pytest.mark.parametrize("walk", WALKS.values(), ids=WALKS)
def test_the_same_field_in_arguments_the_model_wrote_is_scanned(reply_with, walk):
    """The whole object, type and all, as the arguments of a call: nothing in it is the provider's."""
    for key in WRITTEN:
        out = json.dumps(walk({"type": "tool_use", "name": "f", key: reply_with(EMAIL)}))
        assert EMAIL not in out and "EMAIL_REDACTED" in out
        # Nor is a value the detectors take for a key.
        assert CALL not in json.dumps(walk({key: [reply_with(CALL)]}))


@fields
@pytest.mark.parametrize("place", DECODED.values(), ids=DECODED)
def test_a_value_the_model_wrote_in_the_shape_of_a_provider_field_is_scanned(reply_with, place):
    for walk in WALKS.values():
        for value, private in VALUES.values():
            assert private not in json.dumps(walk(place(reply_with(value))))


@fields
@pytest.mark.parametrize("name", [name for name in DECODED if name != "root"])
def test_a_random_key_the_model_wrote_in_that_shape_is_scanned(reply_with, name):
    """No detector knows such a key by its look, so only the place tells it from an id. The reply
    itself is told by the path: see `test_a_json_file_the_model_made_is_scanned`."""
    for walk in WALKS.values():
        assert CALL not in json.dumps(walk(DECODED[name](reply_with(CALL))))


# Blocks that hold an id in a provider's reply, here in an object that is no provider's.
BLOCKS: Dict[str, Callable[[str], Any]] = {
    "web_search_tool_result": lambda v: {"type": "web_search_tool_result", "tool_use_id": v},
    "function_call": lambda v: {"type": "function_call", "call_id": v},
    "tool message": lambda v: {"role": "tool", "tool_call_id": v},
    "file_citation": lambda v: {"type": "file_citation", "file_id": v, "file_citation": {"file_id": v}},
    "image_file": lambda v: {"type": "image_file", "image_file": {"file_id": v}},
    "toolUse": lambda v: {"toolUse": {"toolUseId": v}, "caller": {"tool_id": v}},
    "encrypted_index": lambda v: {"type": "web_search_result_location", "encrypted_index": v},
}
CONTAINERS = (
    "content", "citations", "annotations", "results", "attachments", "output", "data", "item", "part", "content_block",
    "delta", "message", "citation", "annotation", "caller", "toolUse", "text", "file_citation", "file_path",
    "image_file", "step_details", "message_creation", "response",
)
PARENTS: Dict[str, Callable[[str, Any], Any]] = {
    "no type": lambda key, held: {key: held},
    "unknown type": lambda key, held: {"type": "note", key: held},
    "only a role": lambda key, held: {"role": "assistant", key: held},
    "a tool's result": lambda key, held: {"type": "message", "content": [{"type": "mcp_tool_result", key: held}]},
    "decoded tool output": lambda key, held: {"object": "response", "output": [{"type": "mcp_call", "output": {key: held}}]},
    "an agent's data": lambda key, held: {"artifacts": [{"parts": [{"kind": "data", "data": {key: held}}]}]},
    # A provider's kind counts only where everything above it is the provider's too.
    "a known type deeper down": lambda key, held: {"report": {"type": "message", "content": [{"type": "text", key: held}]}},
}


@pytest.mark.parametrize("block", BLOCKS.values(), ids=BLOCKS)
@pytest.mark.parametrize("parent", PARENTS.values(), ids=PARENTS)
def test_a_container_of_an_object_that_is_no_providers_is_scanned(block, parent):
    for key in CONTAINERS:
        if key == "caller" and parent is PARENTS["a tool's result"]:
            continue  # there the provider itself says which call made this one
        for value, private in ((CALL, CALL), VALUES["api key"], VALUES["e-mail"]):
            for held in ([block(value)], block(value)):
                for walk in WALKS.values():
                    assert private not in json.dumps(walk(parent(key, held))), key


@fields
@kept
def test_an_id_with_a_uuid_comes_back_as_sent(reply_with, walk):
    """The digits of some UUIDs read as a phone number."""
    numbers = random.Random(2)
    for prefix in ("", "call_", "chatcmpl-tool-"):
        for _ in range(15):
            reply = reply_with(prefix + str(uuid.UUID(int=numbers.getrandbits(128))))
            assert walk(reply) == reply


@pytest.mark.parametrize("walk", WALKS.values(), ids=WALKS)
@pytest.mark.parametrize(
    "node",
    [
        {"call_id": EMAIL}, {"embedding": EMAIL}, {"data": EMAIL}, {"result": EMAIL}, {"file_id": EMAIL},
        {"thread_id": EMAIL}, {"type": "text", "tool_use_id": EMAIL}, {"role": "assistant", "tool_call_id": EMAIL},
        {"type": "image", "mimeType": "image/png", "data": EMAIL}, {"b64_json": EMAIL},
        {"type": "image_generation_call", "revised_prompt": EMAIL}, {"audio": {"transcript": EMAIL}},
        {"type": "function_call", "call_id": {"a": EMAIL}},
    ],
    ids=lambda node: json.dumps(node)[:40],
)
def test_the_same_name_in_another_place_is_scanned(node, walk):
    assert EMAIL not in json.dumps(walk(node))


# Through the proxy, with a stand-in for the provider.

client = TestClient(app)


@pytest.fixture
def vk(monkeypatch):
    key = "vk-provider-values"
    for name, value in {
        "VALID_VIRTUAL_KEYS": key, "_valid_virtual_keys_set": frozenset({key}), "UPSTREAM_BASE_URL": GATEWAY,
        "UPSTREAM_API_KEY": "sk-proxy-global-key", "OPENAI_API_KEY": None, "DEFAULT_UPSTREAM_PROVIDER": "openai",
        "SHIELD_FAILURE_MODE": "FAIL_CLOSED", "ENABLE_FINOPS_METERING": False, "ENABLE_RESPONSE_PII_REDACTION": True,
        "ENABLE_TIER2_ENTROPY": True, "ENABLE_RETRY_FAILOVER": False, "ENABLE_BLAST_RADIUS_LIMITS": False,
        "ENABLE_CANARY_TRIPWIRE": False, "ENABLE_WATERMARKING": False,
    }.items():
        monkeypatch.setattr(settings, name, value)
    return {"Authorization": f"Bearer {key}"}


def _post(httpx_mock, vk, path: str, reply: Any, body: dict) -> Any:
    """The client's reply: the JSON of a whole one, or the events of a stream (`reply` is a list)."""
    if not isinstance(reply, list):
        httpx_mock.add_response(method="POST", url=f"{GATEWAY}{path}", json=reply)
        response = client.post(path, headers=vk, json=body)
        assert response.status_code == 200, response.text
        return response.json()
    stream = "".join(f"data: {json.dumps(event)}\n\n" for event in reply).encode()
    httpx_mock.add_response(
        method="POST", url=f"{GATEWAY}{path}", content=stream, headers={"content-type": "text/event-stream"}
    )
    response = client.post(path, headers=vk, json=body)
    assert response.status_code == 200, response.text
    return [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]


@pytest.mark.parametrize("streamed", [False, True], ids=["whole", "streamed"])
def test_a_responses_tool_call_makes_the_round_trip(httpx_mock, vk, streamed):
    call = {"type": "function_call", "id": "fc_1", "call_id": CALL, "name": "f", "arguments": '{"q": "ok"}'}
    whole = {"id": "resp_1", "object": "response", "status": "completed", "output": [call]}
    events = [
        {"type": "response.output_item.added", "output_index": 0, "item": {**call, "arguments": ""}},
        {"type": "response.function_call_arguments.delta", "item_id": CALL, "output_index": 0, "delta": '{"q": "ok"}'},
        {"type": "response.function_call_arguments.done", "item_id": CALL, "output_index": 0, "arguments": '{"q": "ok"}'},
        {"type": "response.output_item.done", "output_index": 0, "item": call},
        {"type": "response.completed", "response": whole},
    ]
    reply = events if streamed else whole
    body = {"model": "m", "input": "hi", "stream": streamed}
    got = _post(httpx_mock, vk, "/v1/responses", reply, body)
    if streamed:  # the arguments may be cut into more events than the provider sent
        got = [event for event in got if not event["type"].endswith("arguments.delta")]
        reply = [event for event in reply if not event["type"].endswith("arguments.delta")]
    assert got == reply

    seen = (got[-1]["response"] if streamed else got)["output"][0]["call_id"]
    turn = {"type": "function_call_output", "call_id": seen, "output": "done"}
    _post(httpx_mock, vk, "/v1/responses", whole, {"model": "m", "previous_response_id": "resp_1", "input": [turn]})
    assert json.loads(httpx_mock.get_requests()[-1].content)["input"][0]["call_id"] == CALL


@pytest.mark.parametrize("streamed", [False, True], ids=["whole", "streamed"])
def test_an_anthropic_web_search_turn_comes_back_as_sent(httpx_mock, vk, streamed):
    result = {"type": "web_search_tool_result", "tool_use_id": SERVER_CALL, "content": []}
    citation = {"type": "web_search_result_location", "url": "https://example.org/", "encrypted_index": INDEX}
    events = [
        {"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "content": []}},
        {"type": "content_block_start", "index": 0, "content_block": result},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "citations_delta", "citation": citation}},
        {"type": "content_block_stop", "index": 1},
        {"type": "message_stop"},
    ]
    whole = {"id": "msg_1", "type": "message", "content": [result, {"type": "text", "text": "ok", "citations": [citation]}]}
    reply = events if streamed else whole
    body = {"model": "claude-x", "stream": streamed, "messages": [{"role": "user", "content": "hi"}]}
    assert _post(httpx_mock, vk, "/v1/messages", reply, body) == reply


def test_a_retrieved_batch_keeps_its_file_ids(httpx_mock, vk):
    batch = {"id": "batch_1", "object": "batch", "input_file_id": CALL, "output_file_id": CALL}
    httpx_mock.add_response(method="GET", url=f"{GATEWAY}/v1/batches/batch_1", json=batch)
    assert client.get("/v1/batches/batch_1", headers=vk).json() == batch


PHONE = "+1 415 555 0132"
KEY = VALUES["key"][0]
MADE_BY_THE_MODEL = {
    "attachments": [{"file_id": EMAIL}, {"file_id": KEY}],
    "picture": {"type": "image", "mimeType": "image/png", "data": EMAIL},
    "contacts": [{"type": "phone_call", "call_id": PHONE}],
    "turn": {"role": "tool", "tool_call_id": EMAIL},
    "object": "batch",
    "input_file_id": CALL,  # a random key: no detector knows it by its look
    "has_more": True,
    "first_id": CALL,
    "data": [{"type": "phone_call", "call_id": CALL}],
    "content": [{"type": "tool_result", "tool_use_id": CALL}],
}


def _assert_scanned(got: Any) -> None:
    text = json.dumps(got)
    assert not [value for value in (EMAIL, KEY, PHONE, CALL) if value in text]
    assert text.count("_REDACTED]") == 9


# Every route under a word of `_RESOURCES` whose reply is what a file holds, not an object of the provider.
FILES = (
    "/v1/files/file-1/content", "/v1/containers/cntr_1/files/cfile_1/content", "/v1/vector_stores/vs_1/files/file-1/content",
    "/v1/skills/skill_1/content", "/v1/skills/skill_1/versions/1/content", "/v1/videos/video_1/content",
    "/v1beta/files/abc:download", "/download/v1beta/files/abc:download", "/v1beta/fileSearchStores/s/media/blob",
    "/v1beta/environments/e/files/out/report.json", "/v1beta/environments/e/files/files",
)  # fmt: skip


@pytest.mark.parametrize("path", FILES)
def test_a_file_with_the_names_of_ids_is_scanned(httpx_mock, vk, path):
    flat = {key: CALL for fields in _RESOURCES.values() for ids in fields.values() for key in ids.split()}
    file = {**flat, "id": "x", "data": [flat], "files": [flat], "file": flat, "content": [flat], "response": flat}
    httpx_mock.add_response(method="GET", url=f"{GATEWAY}{path}", json=file)
    assert CALL not in client.get(path, headers=vk).text
    assert CALL.encode() not in (_restore_whole_reply(json.dumps(file).encode(), Vault(), path) or b"")


@pytest.mark.parametrize(
    ("path", "reply"),
    [
        ("/v1/messages/batches/b/results", {"custom_id": CALL, "result": {"type": "succeeded", "message": {"content": [
            {"type": "tool_use", "name": "f", "input": {"file_id": CALL, "name": CALL}}, {"type": "text", "text": f"it is {CALL}"},
        ]}}}),
        ("/v1/evals/e/runs/r/output_items", {"object": "list", "data": [
            {"datasource_item": {"file_id": CALL, "run_id": CALL}, "sample": {"output": [{"content": CALL}]}}
        ]}),
        ("/v1/evals/e/runs/r", {"data_source": {"source": {"content": [{"item": {"file_id": CALL, "eval_id": CALL}}]}}}),
        ("/v1/vector_stores/vs/search", {"data": [{"content": [{"text": CALL}], "attributes": {"file_id": CALL}}]}),
        ("/v1/threads/t/messages", {"data": [{"content": [{"text": {"value": CALL}}], "metadata": {"file_id": CALL}}]}),
        ("/v1/conversations/c/items", {"data": [{"content": [{"text": CALL}], "output": {"file_id": CALL}}]}),
        ("/v1/chat/completions/c/messages", {"data": [{"content": CALL, "message_batch_id": CALL}]}),
        # An object that only the table knows gets the ids of the table, not those of its kind.
        ("/v1/realtime/client_secrets", {"session": {"tools": [
            {"type": "batch", "input_file_id": CALL}, {"type": "message", "content": [{"type": "file_citation", "file_id": CALL}]},
        ]}}),
        ("/v1/realtime/calls", {"value": CALL, "client_secret": CALL}),
        ("/v1beta/models/m:generateContent", {"name": CALL, "nextPageToken": CALL, "models": [{"name": CALL}]}),
    ],
)
def test_stored_content_in_a_reply_of_the_provider_is_scanned(httpx_mock, vk, path, reply):
    assert CALL not in json.dumps(_ask(httpx_mock, vk, path, reply))


def test_the_table_names_no_place_that_a_model_or_a_caller_fills():
    steps = {step for fields in _RESOURCES.values() for path in fields for step in path.replace("metadata.output", "").split(".")}
    assert not steps & {"metadata", "attributes", "arguments", "input", "args", "parameters", "variables", "functionCall"}


@pytest.mark.parametrize("path", ["/v1/containers/cntr_1/files/cfile_1/content", "/v1/files/file-1/content", "/v1beta/files/abc:download"])
def test_a_json_file_the_model_made_is_scanned(httpx_mock, vk, path):
    httpx_mock.add_response(method="GET", url=f"{GATEWAY}{path}", json=MADE_BY_THE_MODEL)
    _assert_scanned(client.get(path, headers=vk).json())
    _assert_scanned(json.loads(_restore_whole_reply(json.dumps(MADE_BY_THE_MODEL).encode(), Vault(), path) or b""))


def test_a_call_that_is_the_reply_itself(httpx_mock, vk):
    """One item of a conversation is the provider's. On any other path it is anybody's JSON."""
    item = {"type": "function_call_output", "id": "fc_1", "call_id": CALL, "output": "ok"}
    for path, is_kept in (("/v1/conversations/conv_1/items/fc_1", True), ("/v1/other/fc_1", False)):
        httpx_mock.add_response(method="GET", url=f"{GATEWAY}{path}", json=item)
        assert (client.get(path, headers=vk).json() == item) is is_kept


@pytest.mark.parametrize("streamed", [False, True], ids=["whole", "streamed"])
def test_an_answer_that_is_an_object_is_scanned(httpx_mock, vk, streamed):
    message = {"role": "assistant", "content": MADE_BY_THE_MODEL}
    reply: Any = {"choices": [{"index": 0, "delta" if streamed else "message": message}]}
    body = {"model": "m", "stream": streamed, "messages": [{"role": "user", "content": "hi"}]}
    _assert_scanned(_post(httpx_mock, vk, "/v1/chat/completions", [reply] if streamed else reply, body))


def test_an_answer_under_a_key_of_its_own_is_scanned(httpx_mock, vk):
    reply = {"success": True, "result": {"response": MADE_BY_THE_MODEL}}
    body = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    _assert_scanned(_post(httpx_mock, vk, "/v1/chat/completions", reply, body))


def test_the_data_part_of_an_agents_answer_is_scanned(httpx_mock, vk, monkeypatch):
    monkeypatch.setattr("llm_shield_proxy.engines.crypto_vault.get_crypto_dek", lambda: b"k" * 32)
    parts = [{"kind": "data", "data": MADE_BY_THE_MODEL}]
    reply = {"jsonrpc": "2.0", "id": 1, "result": {"kind": "task", "artifacts": [{"parts": parts}]}}
    params = {"message": {"role": "user", "parts": [{"kind": "text", "text": "hi"}]}}
    body = {"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": params}
    _assert_scanned(_post(httpx_mock, vk, "/v1/a2a", reply, body))


EMBEDDINGS = {"object": "list", "model": "m", "data": [{"object": "embedding", "index": 0, "embedding": VECTOR}]}
PICTURES = {"created": 1, "data": [{"b64_json": VECTOR}, {"b64_json": VECTOR, "url": "https://example.org/1"}]}
# (a path, the reply to it): the route the client called, with any prefix.
ENCODED = [
    ("/v1/embeddings", EMBEDDINGS), ("/openrouter/api/v1/embeddings", EMBEDDINGS), ("/openai/deployments/e/embeddings", EMBEDDINGS),
    ("/v1/images/generations", PICTURES), ("/v1/images/edits", PICTURES), ("/openai/v1/images/variations", PICTURES),
]
encoded = pytest.mark.parametrize(("path", "reply"), ENCODED, ids=[path for path, _ in ENCODED])


@encoded
def test_encoded_data_of_its_own_route_comes_back_as_sent(httpx_mock, vk, path, reply):
    assert _post(httpx_mock, vk, path, reply, {"model": "m", "input": "hi", "prompt": "hi"}) == reply
    body = json.dumps(reply).encode()
    assert json.loads(_restore_whole_reply(body, Vault(), path + "?api-version=1")) == reply  # the Envoy listener


@encoded
def test_encoded_data_of_another_route_is_scanned(httpx_mock, vk, path, reply):
    chat = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    assert VECTOR not in json.dumps(_post(httpx_mock, vk, "/v1/chat/completions", reply, chat))
    assert VECTOR not in json.dumps(_post(httpx_mock, vk, "/v1/chat/completions", [reply], {**chat, "stream": True}))
    httpx_mock.add_response(method="GET", url=f"{GATEWAY}/v1/files/file-1/content", json=reply)
    assert VECTOR not in client.get("/v1/files/file-1/content", headers=vk).text
    for known in ("/v1/chat/completions", "/v1/my-embeddings", "/v1/embeddings/x", "/v1/images", None):
        assert VECTOR.encode() not in (_restore_whole_reply(json.dumps(reply).encode(), Vault(), known) or b"")
    # Its own name in the JSON is not the route.
    for name in ("embeddings", "images"):
        for walk in WALKS.values():
            assert VECTOR not in json.dumps(walk({"type": name, "object": name, "route": name, **reply}))


@encoded
def test_every_other_field_of_such_a_reply_is_scanned(httpx_mock, vk, path, reply):
    """An images reply holds the prompt as a model wrote it again."""
    entry = {"revised_prompt": f"A card for {EMAIL}", "embeddings": EMAIL, "b64": EMAIL}
    deeper = [{"data": [{"embedding": EMAIL, "b64_json": EMAIL}]}, {"arguments": {"embedding": EMAIL, "b64_json": EMAIL}}]
    odd = [{"embedding": {"a": EMAIL}, "b64_json": [EMAIL]}]
    sent = {**reply, "data": [*reply["data"], entry, *deeper, *odd], "embedding": EMAIL, "b64_json": EMAIL}
    sent["other"] = {"data": [{"embedding": EMAIL, "b64_json": EMAIL}]}
    got = _post(httpx_mock, vk, path, sent, {"model": "m", "input": "hi", "prompt": "hi"})
    assert got["data"][: len(reply["data"])] == reply["data"]
    assert EMAIL not in json.dumps(got)


@fields
@pytest.mark.parametrize("streamed", [False, True], ids=["whole", "streamed"])
def test_the_same_field_in_text_the_model_wrote_is_scanned(httpx_mock, vk, reply_with, streamed):
    """As the text of the answer and as the arguments of a tool call, both JSON the model wrote."""
    text = json.dumps(reply_with(EMAIL))
    pieces = [text[i : i + 9] for i in range(0, len(text), 9)] if streamed else [text]
    events = []
    for piece in pieces:
        call = {"index": 0, "id": "call_1", "type": "function", "function": {"name": "f", "arguments": piece}}
        message = {"role": "assistant", "content": piece, "tool_calls": [call]}
        events.append({"id": "c", "choices": [{"index": 0, "delta" if streamed else "message": message}]})
    events.append({"id": "c", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
    body = {"model": "m", "stream": streamed, "messages": [{"role": "user", "content": "hi"}]}
    got = _post(httpx_mock, vk, "/v1/chat/completions", events if streamed else events[0], body)
    answer = arguments = ""
    for event in got if streamed else [got]:
        for choice in event["choices"]:
            message = choice["delta" if streamed else "message"]
            answer += message.get("content") or ""
            arguments += "".join(call["function"]["arguments"] for call in message.get("tool_calls") or [])
    assert EMAIL not in answer and "EMAIL_REDACTED" in answer
    assert EMAIL not in arguments and "EMAIL_REDACTED" in arguments


GEMINI_PATHS = {"whole": "/v1beta/models/m:generateContent", "array": "/v1beta/models/m:streamGenerateContent"}
GEMINI_PATHS["streamed"] = GEMINI_PATHS["array"] + "?alt=sse"
gemini = pytest.mark.parametrize("form", GEMINI_PATHS)


def _gemini(value: str, *parts: Any) -> Dict[str, Any]:
    """A reply of the Gemini API with `value` in every field that holds an id of Google's."""
    maps = {"placeId": value, "placeAnswerSources": {"reviewSnippets": [{"reviewId": value}]}}
    chunks = [{"maps": maps}, {"retrievedContext": {"fileSearchStore": value, "mediaId": value}}]
    grounding = {"googleMapsWidgetContextToken": value, "groundingChunks": chunks}
    content = {"role": "model", "parts": [*parts, {"text": "ok"}]}
    candidate = {"index": 0, "content": content, "continuationToken": value, "groundingMetadata": grounding}
    return {"responseId": value, "candidates": [{**candidate, "finishReason": "STOP"}]}


def _ask_gemini(httpx_mock, vk, form: str, reply: Any) -> Any:
    path, body = GEMINI_PATHS[form], {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}
    if form != "array":
        got = _post(httpx_mock, vk, path, [reply] if form == "streamed" else reply, body)
        return got[0] if form == "streamed" else got
    httpx_mock.add_response(method="POST", url=f"{GATEWAY}{path}", json=[reply])
    return client.post(path, headers=vk, json=body).json()[0]


@gemini
def test_the_ids_of_a_gemini_reply_come_back_as_sent(httpx_mock, vk, form):
    reply = _gemini(CALL)
    assert _ask_gemini(httpx_mock, vk, form, reply) == reply
    whole = json.dumps([reply] if form == "array" else reply).encode()
    assert json.loads(_restore_whole_reply(whole, Vault(), GEMINI_PATHS[form]) or b"") == json.loads(whole)  # Envoy


@gemini
@pytest.mark.parametrize("kind", ["e-mail", "key", "password", "api key"])
def test_another_value_in_an_id_of_a_gemini_reply_is_scanned(httpx_mock, vk, form, kind):
    value, private = VALUES[kind]
    assert private not in json.dumps(_ask_gemini(httpx_mock, vk, form, _gemini(value)))


@gemini
def test_the_same_names_where_the_model_writes_are_scanned(httpx_mock, vk, form):
    written = _gemini(CALL)
    parts = [{"functionCall": {"name": "f", "args": written}}, {"text": json.dumps(written)}, written]
    reply = {**_gemini("ok", *parts), "data": [written], "other": written}
    assert CALL not in json.dumps(_ask_gemini(httpx_mock, vk, form, reply))


def test_a_reply_in_another_format_gives_the_gemini_names_no_place():
    for walk in WALKS.values():
        assert CALL not in json.dumps(walk(_gemini(CALL)))


# Pictures, sound and links inside a chat, Responses or Gemini reply: by the route and every step to the field.

REDIRECT = "https://vertexaisearch.cloud.google.com/grounding-api-redirect/" + INDEX.replace("+", "-").replace("/", "_")
CHAT, RESPONSES, GEMINI = "/v1/chat/completions", "/v1/responses", GEMINI_PATHS["whole"]
PICTURE_EVENT = "response.image_generation_call.partial_image"


def _sound(value: Any, holder: str = "message") -> Dict[str, Any]:
    sound = {"id": "audio_1", "data": value, "expires_at": 1}
    if holder == "message":  # in a stream the words can leave in a later event
        sound["transcript"] = "ok"
    return {"id": "c", "choices": [{"index": 0, holder: {"role": "assistant", "content": None, "audio": sound}}]}


def _drawn(value: Any, **more: Any) -> Dict[str, Any]:
    return {"type": "image_generation_call", "id": "ig_1", "status": "completed", "result": value, **more}


def _blob(value: Any, mime: Any = "image/png") -> Dict[str, Any]:
    parts = [{"text": "ok"}, {"inlineData": {"mimeType": mime, "data": value}}]
    return {"candidates": [{"index": 0, "content": {"role": "model", "parts": parts}, "finishReason": "STOP"}]}


def _links(value: str) -> Dict[str, Any]:
    """`sdkBlob` holds the search terms and the links again, as JSON in base64."""
    blob = base64.b64encode(json.dumps([["weather", value]] * 3).encode()).decode()
    chunks = [{"web": {"uri": value, "title": "ok"}}, {"image": {"sourceUri": value, "imageUri": value}}]
    chunks += [{"maps": {"uri": value}}, {"retrievedContext": {"uri": value}}]
    grounding = {"groundingChunks": chunks, "searchEntryPoint": {"sdkBlob": blob}}
    content = {"role": "model", "parts": [{"text": "ok"}]}
    return {"candidates": [{"index": 0, "content": content, "groundingMetadata": grounding, "finishReason": "STOP"}]}


# (the path, the reply around the value; a list is a stream)
MEDIA: Dict[str, Any] = {
    "chat": (CHAT, _sound),
    "azure chat": ("/openai/deployments/d/chat/completions", _sound),
    "chat stream": (CHAT, lambda v: [_sound(v, "delta"), _sound(v, "delta")]),
    "responses": (RESPONSES, lambda v: _response(_drawn(v, output_format="png"))),
    "responses item event": (RESPONSES, lambda v: [{"type": "response.output_item.done", "output_index": 0, "item": _drawn(v)}]),
    "responses last event": (RESPONSES, lambda v: [{"type": "response.completed", "response": _response(_drawn(v))}]),
    "responses preview": (RESPONSES, lambda v: [{"type": PICTURE_EVENT, "output_index": 0, "partial_image_b64": v}] * 2),
    "responses sound": (RESPONSES, lambda v: [{"type": "response.audio.delta", "delta": v}] * 2),
    "images stream": ("/v1/images/generations", lambda v: [
        {"type": "image_generation.partial_image", "b64_json": v}, {"type": "image_generation.completed", "b64_json": v},
    ]),
    "images edit stream": ("/v1/images/edits", lambda v: [{"type": "image_edit.completed", "b64_json": v}]),
    "gemini": (GEMINI, _blob),
    "gemini sound": (GEMINI, lambda v: _blob(v, "audio/L16;codec=pcm;rate=24000")),
    "gemini stream": (GEMINI_PATHS["streamed"], lambda v: [_blob(v), _blob(v)]),
}
media = pytest.mark.parametrize(("path", "reply_with"), MEDIA.values(), ids=MEDIA)
ASK = {
    "model": "m", "prompt": "hi", "input": "hi", "messages": [{"role": "user", "content": "hi"}],
    "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
}


def _ask(httpx_mock, vk, path: str, reply: Any) -> Any:
    return _post(httpx_mock, vk, path, reply, {**ASK, "stream": isinstance(reply, list)})


@media
def test_a_picture_or_a_sound_in_a_reply_comes_back_as_sent(httpx_mock, vk, path, reply_with):
    reply = reply_with(VECTOR)
    assert _ask(httpx_mock, vk, path, reply) == reply
    if not isinstance(reply, list):
        assert json.loads(_restore_whole_reply(json.dumps(reply).encode(), Vault(), path) or b"") == reply  # Envoy


@media
@pytest.mark.parametrize("on", [True, False], ids=["scanning", "no scanning"])
def test_what_is_encoded_in_a_picture_is_passed_on_and_what_is_written_there_is_not(httpx_mock, vk, monkeypatch, path, reply_with, on):
    """The limit of keeping the field: its bytes are not read, so text in them is not found."""
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", on)
    inside = reply_with(VALUES["encoded text"][0])
    assert _ask(httpx_mock, vk, path, inside) == inside
    for kind in ("e-mail", "phone", "ssn", "card", "sentence", "key", "password", "api key"):
        value, private = VALUES[kind]
        assert (private in json.dumps(_ask(httpx_mock, vk, path, reply_with(value)))) is not on, kind


@pytest.mark.parametrize(
    ("path", "reply"),
    [
        *[(GEMINI, _blob(VALUES["encoded text"][0], mime)) for mime in ("text/csv", "image/svg+xml", "application/json", "", None, 7)],
        (RESPONSES, _response(_drawn(VALUES["encoded text"][0], output_format="svg"))),
        (RESPONSES, [{"type": PICTURE_EVENT, "output_format": "svg", "partial_image_b64": VALUES["encoded text"][0]}]),
    ],
)
def test_a_file_whose_type_is_text_is_scanned(httpx_mock, vk, path, reply):
    assert VALUES["encoded text"][1] not in json.dumps(_ask(httpx_mock, vk, path, reply))


@media
def test_the_same_reply_on_another_route_is_scanned(httpx_mock, vk, path, reply_with):
    for other in {CHAT, RESPONSES, GEMINI, "/v1/completions", "/v1/messages"} - {path}:
        if not (path.endswith(CHAT[3:]) and other == CHAT) and not ("/models/" in path and other == GEMINI):
            assert VECTOR not in json.dumps(_ask(httpx_mock, vk, other, reply_with(VECTOR)))


@pytest.mark.parametrize("path", [CHAT, RESPONSES, GEMINI, "/v1/images/generations"])
def test_a_picture_where_the_model_writes_is_scanned(httpx_mock, vk, path):
    """As the arguments of a call, a decoded answer, or beside the field with the right name."""
    shapes = [reply_with(VECTOR) for _, reply_with in MEDIA.values()]
    made = [shape[0] if isinstance(shape, list) else shape for shape in shapes]
    made += [_drawn(VECTOR), {"audio": {"data": VECTOR}}, {"inlineData": {"mimeType": "image/png", "data": VECTOR}}]
    for one in made:
        call = {"functionCall": {"name": "f", "args": one}}
        for reply in (
            {"choices": [{"index": 0, "message": {"role": "assistant", "content": one, "parsed": one}}]},
            {"choices": [{"index": 0, "message": {"audio": {"note": one}, "tool_calls": [{"function": {"arguments": one}}]}}]},
            _response({"type": "function_call", "arguments": one}, {"type": "mcp_call", "output": one, "result": VECTOR}),
            _response({"type": "message", "content": [{"type": "output_text", "text": "ok", "parsed": one}]}),
            {"candidates": [{"content": {"parts": [call, {"functionResponse": {"response": one}}], "note": one}}]},
            {"result": one, "metadata": one},
        ):
            assert VECTOR not in json.dumps(_ask(httpx_mock, vk, path, reply))


# The right name one step away from its place, or an id below a place that holds none.
NEAR: Dict[str, Any] = {
    "gemini part": (GEMINI, {"candidates": [{"content": {"parts": [{"mimeType": "image/png", "data": VECTOR}]}}]}),
    "chat message": (CHAT, {"choices": [{"message": {"data": VECTOR}}]}),
    "picture in a message": (RESPONSES, _response({"type": "message", "content": [_drawn(VECTOR)]})),
    "event in a message": (
        RESPONSES, _response({"type": "message", "content": [{"type": PICTURE_EVENT, "partial_image_b64": VECTOR}]})
    ),
    "call in a chat message": (
        CHAT, {"choices": [{"message": {"type": "message", "content": [{"type": "function_call", "call_id": CALL}]}}]}
    ),
    "data of a chat reply": (CHAT, {"data": [{"type": "function_call", "call_id": CALL}]}),
}


@pytest.mark.parametrize(("path", "reply"), NEAR.values(), ids=NEAR)
def test_a_field_one_step_away_from_its_place_is_scanned(httpx_mock, vk, path, reply):
    out = json.dumps(_ask(httpx_mock, vk, path, reply))
    assert VECTOR not in out and CALL not in out


def test_a_drawn_picture_read_again_later_is_kept(httpx_mock, vk):
    item = _drawn(VECTOR)
    for path, reply, is_kept in (
        ("/v1/responses/resp_1", _response(item), True),
        ("/v1/conversations/conv_1/items", {"object": "list", "data": [item], "has_more": False}, True),
        ("/v1/conversations/conv_1/items/ig_1", item, True),
        ("/v1/responses/resp_1", item, False),
        ("/v1/files/file-1/content", _response(item), False),
        ("/v1/other/1", _response(item), False),
    ):
        httpx_mock.add_response(method="GET", url=f"{GATEWAY}{path}", json=reply)
        assert (client.get(path, headers=vk).json() == reply) is is_kept, path


@gemini
def test_the_links_of_a_gemini_search_come_back_as_sent(httpx_mock, vk, form):
    reply = _links(REDIRECT)
    assert redact_model_originated_text(REDIRECT, Vault()) != REDIRECT
    assert _ask_gemini(httpx_mock, vk, form, reply) == reply


@gemini
@pytest.mark.parametrize("value", [EMAIL, "4111-1111-1111-1111", KEY, f"api_key={UUID}"])
def test_a_value_in_a_link_of_a_gemini_search_is_replaced(httpx_mock, vk, form, value):
    link = f"https://example.org/find?q={value}"
    reply = _links(link)
    text = json.dumps(_ask_gemini(httpx_mock, vk, form, reply))
    assert value not in text and reply["candidates"][0]["groundingMetadata"]["searchEntryPoint"]["sdkBlob"] not in text


def test_a_link_where_the_model_writes_is_scanned(httpx_mock, vk):
    parts = [{"functionCall": {"name": "f", "args": _links(REDIRECT)}}, {"web": {"uri": REDIRECT}}, _links(REDIRECT)]
    reply = {"candidates": [{"content": {"role": "model", "parts": parts}, "web": {"uri": REDIRECT}}], "web": {"uri": REDIRECT}}
    assert INDEX[:20].replace("+", "-").replace("/", "_") not in json.dumps(_ask_gemini(httpx_mock, vk, "whole", reply))


# The ids of stored objects: by the resource that the path names and every step to the field.

STORE = "/v1/vector_stores/vs_1/search"
# (the path, the reply around the id; a list is a stream). tests/test_every_id_of_the_sdks_is_kept.py has every field.
STORED: Dict[str, Any] = {
    "gemini cache": ("/v1beta/cachedContents", lambda v: {"name": v, "model": "models/m"}),
    "gemini caches": ("/v1beta/cachedContents", lambda v: {"cachedContents": [{"name": v}], "nextPageToken": v}),
    "gemini file": ("/v1beta/files", lambda v: {"files": [{"name": v, "uri": v, "displayName": "ok"}]}),
    "gemini video": ("/v1beta/models/m/operations/o", lambda v: {
        "name": v, "done": True, "response": {"generateVideoResponse": {"generatedSamples": [{"video": {"uri": v}}]}}
    }),
    "gemini batch": ("/v1beta/batches/b", lambda v: {"name": v, "metadata": {"output": {"inlinedResponses": {
        "inlinedResponses": [{"response": _gemini(v), "metadata": {"key": "ok"}}]
    }}}, "response": {"responsesFile": v}}),
    "vector store search": (STORE, lambda v: {"object": "vector_store.search_results.page", "data": [{"file_id": v}], "next_page": v}),
    "fine-tuning job": ("/v1/fine_tuning/jobs/ftjob-1", lambda v: {
        "object": "fine_tuning.job", "organization_id": v, "training_file": v, "result_files": [v]
    }),
    "assistant": ("/openai/assistants/asst_1", lambda v: {"tool_resources": {"file_search": {"vector_store_ids": [v]}}}),
    "response": (RESPONSES, lambda v: {
        **_response({"type": "code_interpreter_call", "container_id": v}), "previous_response_id": v,
        "tools": [{"type": "file_search", "vector_store_ids": [v]}],
    }),
    "response stream": (RESPONSES, lambda v: [{"type": "response.completed", "response": {**_response(), "previous_response_id": v}}]),
    "claude citation": ("/v1/messages", lambda v: {"type": "message", "content": [_text("text", citations=[{"type": "char_location", "file_id": v}])]}),
    "claude citation stream": ("/v1/messages", lambda v: [
        {"type": "content_block_delta", "index": 0, "delta": {"type": "citations_delta", "citation": {"type": "char_location", "file_id": v}}}
    ]),
    "claude text block stream": ("/v1/messages", lambda v: [{"type": "content_block_start", "index": 0, "content_block": {
        "type": "text", "text": "", "citations": [{"type": "char_location", "file_id": v}]
    }}]),
    "claude batch": ("/v1/messages/batches/b", lambda v: {"type": "message_batch", "results_url": v}),
    "claude resumption": ("/v1/messages", lambda v: {"type": "message", "content": [], "stop_details": {"resumption": {"token": v}}}),
    "realtime secret": ("/v1/realtime/client_secrets", lambda v: {"value": v, "expires_at": 1}),
    "translation secret": ("/v1/realtime/translations/client_secrets", lambda v: {"value": v}),
    "realtime session": ("/v1/realtime/sessions", lambda v: {"client_secret": {"value": v, "expires_at": 1}}),
    "transcription session": ("/v1/realtime/transcription_sessions", lambda v: {"client_secret": {"value": v}}),
    "chatkit session": ("/v1/chatkit/sessions", lambda v: {"object": "chatkit.session", "client_secret": v}),
    "run stream": ("/v1/threads/t/runs", lambda v: [{"object": "thread.run.step.delta", "delta": {"step_details": {
        "type": "tool_calls", "tool_calls": [{"index": 0, "code_interpreter": {"outputs": [{"type": "image", "image": {"file_id": v}}]}}]
    }}}]),
    "picture link": ("/v1/images/generations", lambda v: {"created": 1, "data": [{"url": v}]}),
}  # fmt: skip
stored = pytest.mark.parametrize(("path", "reply_with"), STORED.values(), ids=STORED)


@stored
def test_the_id_of_a_stored_object_comes_back_as_sent(httpx_mock, vk, path, reply_with):
    for sample in SAMPLES:
        reply = reply_with(sample)
        assert _ask(httpx_mock, vk, path, reply) == reply
        if not isinstance(reply, list):
            assert json.loads(_restore_whole_reply(json.dumps(reply).encode(), Vault(), path) or b"") == reply  # Envoy
            httpx_mock.add_response(method="GET", url=f"{GATEWAY}{path}", json=reply)
            assert client.get(path, headers=vk).json() == reply


@stored
@pytest.mark.parametrize("on", [True, False], ids=["scanning", "no scanning"])
def test_another_value_in_the_id_of_a_stored_object_is_replaced(httpx_mock, vk, monkeypatch, path, reply_with, on):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", on)
    for kind in ("e-mail", "phone", "ssn", "card", "sentence", "key", "password", "api key"):
        value, private = VALUES[kind]
        assert (private in json.dumps(_ask(httpx_mock, vk, path, reply_with(value)))) is not on, kind


@stored
def test_the_same_reply_where_the_model_a_tool_or_the_caller_writes_is_scanned(httpx_mock, vk, path, reply_with):
    made = reply_with(CALL)
    made = made[0] if isinstance(made, list) else made
    flat = {key: CALL for key in ("name", "uri", "file_id", "organization_id", "vector_store_ids", "nextPageToken", "previous_response_id")}
    for one in (made, flat):
        call = {"type": "tool_use", "name": "f", "input": one}
        for reply in (
            {"metadata": flat, "attributes": one, "result": one, "error": {"details": one}},
            {"data": [{"metadata": flat, "attributes": one, "arguments": one}]},
            _response({"type": "function_call", "arguments": one}, {"type": "mcp_call", "output": one}, {"type": "x", "action": {"env": one}}),
            {"type": "message", "content": [call, {"type": "mcp_tool_result", "content": [one]}]},
            {"candidates": [{"content": {"parts": [{"functionCall": {"name": "f", "args": one}}, {"functionResponse": {"response": one}}]}}]},
            {"output": {"answer": one}, "response": {"answer": one}, "content": json.dumps(one)},
        ):
            assert CALL not in json.dumps(_ask(httpx_mock, vk, path, reply))


@stored
def test_the_same_reply_of_a_file_or_of_a_chat_is_scanned(httpx_mock, vk, path, reply_with):
    made = reply_with(CALL)
    made = made[0] if isinstance(made, list) else made
    for other in (CHAT, GEMINI, "/v1/completions", "/v1/a2a"):
        sent = {"choices": [{"index": 0, "message": {"role": "assistant", "content": made}}], "reply": made}
        assert CALL not in json.dumps(_ask(httpx_mock, vk, other, sent)), other
    written = {"answer": made}
    httpx_mock.add_response(method="GET", url=f"{GATEWAY}/v1/files/file-1/content", json=written)
    assert CALL not in client.get("/v1/files/file-1/content", headers=vk).text


def test_a_name_that_is_no_gemini_resource_is_scanned(httpx_mock, vk):
    for path, reply in (
        ("/v1/assistants/asst_1", {"object": "assistant", "name": CALL}), (CHAT, {"name": CALL, "choices": []}),
        (GEMINI, {"candidates": [{"content": {"parts": [{"functionCall": {"name": CALL, "args": {"name": CALL}}}]}}]}),
        ("/v1/messages", {"type": "message", "content": [{"type": "tool_use", "name": CALL, "input": {}}]}),
    ):
        assert CALL not in json.dumps(_ask(httpx_mock, vk, path, reply)), path
