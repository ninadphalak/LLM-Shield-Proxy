"""A streamed chat reply reaches the client in the shape the client asked for.

FinOps metering adds `stream_options.include_usage` to a streamed chat request, so the
provider sends one more chunk at the end (`choices: []` with the token counts) and adds
`"usage": null` to every chunk. A client that did not ask for usage now gets the stream the
provider would have sent it: the loop `chunk.choices[0]` from the OpenAI quickstart no
longer fails on that last chunk. A client that asked for usage gets it as before.

Text held back at the end of a reply (it could be the start of a stand-in) now leaves inside
the chunk that finishes its choice, with the provider's id, object, created and model. It
used to leave after the finish and the usage chunk in a bare chunk, which openai-python's
stream helper skips, so a reply ending with a restored value lost that value.

The upstream is a stub that answers like the OpenAI API, from the body it received.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app, app_state
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.observability.audit import AuditLogger

client = TestClient(app)

UPSTREAM = "https://api.openai.com"
# Built at run time: a key-shaped literal is not written into the repository.
KEY = {"Authorization": "Bearer " + "sk-" + "proj-" + "stream-shape-test"}
EMAIL = "maria.lindqvist@example.org"
USAGE = {"prompt_tokens": 19, "completion_tokens": 10, "total_tokens": 29}
ASKED = {"include_usage": True}


def provider_stream(body: Dict[str, Any], width: int = 3, n: int = 1, reasoning: str = "", legacy: bool = False,
                    finish: str = "own-chunk", usage_in_finish: bool = False, azure_filter: bool = False,
                    tool: bool = False) -> List[bytes]:
    """What an OpenAI-compatible provider sends for this body, in compact JSON as the OpenAI API writes it.

    The reply echoes the last user message, so a stand-in the proxy sent comes back in it.
    finish: "own-chunk" (a last chunk with an empty delta), "with-text" (on the last text
    chunk) or "none" (the stream is cut off: no finish, no usage, no [DONE]).
    """
    asked = bool((body.get("stream_options") or {}).get("include_usage"))
    prompt = body["prompt"] if legacy else body["messages"][-1]["content"]
    text = json.dumps({"note": "Sure, " + prompt}) if tool else "Sure, " + prompt
    pieces = [text[i:i + width] for i in range(0, len(text), width)]
    envelope = {"id": "chatcmpl-1", "object": "text_completion" if legacy else "chat.completion.chunk",
                "created": 1733500000, "model": "gpt-4o-mini-2024-07-18", "system_fingerprint": "fp_1"}

    def frame(choices: List[Dict[str, Any]], **extra: Any) -> bytes:
        event = {**envelope, "choices": choices, **extra}
        if asked and "usage" not in event:
            event["usage"] = None
        return f"data: {json.dumps(event, separators=(',', ':'), ensure_ascii=False)}\n\n".encode()

    def choice(index: int, field: str, piece: str, done: bool = False) -> Dict[str, Any]:
        delta = {"tool_calls": [{"index": 0, "function": {"arguments": piece}}]} if field == "tool" else {field: piece}
        body_part = {"text": piece} if legacy else {"delta": delta}
        return {"index": index, **body_part, "logprobs": None, "finish_reason": "stop" if done else None}

    out: List[bytes] = []
    if azure_filter:
        out.append(b'data: {"choices":[],"created":0,"id":"","model":"","object":"","prompt_filter_results":'
                   b'[{"prompt_index":0,"content_filter_results":{}}]}\n\n')
    for index in range(n):
        for i in range(0, len(reasoning), width):
            out.append(frame([choice(index, "reasoning_content", reasoning[i:i + width])]))
        for position, piece in enumerate(pieces):
            last = position == len(pieces) - 1
            out.append(frame([choice(index, "tool" if tool else "content", piece, done=last and finish == "with-text")]))
        if finish == "own-chunk":
            done = {"index": index, **({"text": ""} if legacy else {"delta": {}}), "logprobs": None, "finish_reason": "stop"}
            out.append(frame([done], **({"usage": USAGE} if usage_in_finish else {})))
    if finish == "none":
        return out
    if asked and not usage_in_finish:
        out.append(frame([], usage=USAGE))
    out.append(b"data: [DONE]\n\n")
    return out


def stub(**shape: Any):
    def answer(request: httpx.Request) -> httpx.Response:
        stub.sent.append(json.loads(request.content))
        return httpx.Response(200, headers={"content-type": "text/event-stream"},
                              stream=IteratorStream(provider_stream(stub.sent[-1], **shape)))
    return answer


stub.sent = []  # type: ignore[attr-defined]


@pytest.fixture(autouse=True)
def defaults(monkeypatch):
    stub.sent.clear()  # type: ignore[attr-defined]
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", True)


def post(httpx_mock, body: Dict[str, Any], path: str = "/v1/chat/completions", **shape: Any) -> httpx.Response:
    httpx_mock.add_callback(stub(**shape), method="POST", url=UPSTREAM + path, is_reusable=True)
    response = client.post(path, headers=KEY, json={"model": "gpt-4o-mini", "stream": True, **body})
    assert response.status_code == 200, response.text
    return response


def events(text: str) -> List[Dict[str, Any]]:
    return [json.loads(line[5:]) for line in text.splitlines() if line.startswith("data:") and "[DONE]" not in line]


def said(text: str, index: int = 0, field: str = "content") -> str:
    out = ""
    for event in events(text):
        for choice in event["choices"]:
            if choice["index"] == index:
                delta = choice.get("delta", {})
                if field == "arguments":
                    out += "".join(call["function"]["arguments"] for call in delta.get("tool_calls") or [])
                else:
                    out += (choice.get("text") if field == "text" else delta.get(field)) or ""
    return out


def chat(content: str) -> Dict[str, Any]:
    return {"messages": [{"role": "user", "content": content}]}


# --- R2: the usage chunk the proxy asked for ------------------------------------------------


def without_added_usage(frames: List[bytes]) -> bytes:
    """The provider's frames as it sends them to a client that did not ask for usage."""
    out = []
    for frame in frames:
        if frame.startswith(b"data: {"):
            event = json.loads(frame[6:])
            if event["choices"] == [] and isinstance(event.get("usage"), dict):
                continue
        out.append(frame.replace(b',"usage":null', b""))
    return b"".join(out)


@pytest.mark.parametrize("options", [None, {}, {"include_usage": False}, {"include_obfuscation": False}])
def test_a_client_that_did_not_ask_gets_the_stream_without_usage(httpx_mock, options):
    body = chat("Say hello")
    if options is not None:
        body["stream_options"] = dict(options)
    response = post(httpx_mock, body)

    assert stub.sent[0]["stream_options"]["include_usage"] is True  # type: ignore[attr-defined]
    assert response.content == b"".join(provider_stream({**body, "stream_options": {**(options or {}), "include_usage": False}}))
    for event in events(response.text):
        assert event["choices"] and "usage" not in event


@pytest.mark.parametrize("asked", [False, True])
def test_metering_reads_the_same_counts_whether_or_not_the_client_asked(httpx_mock, monkeypatch, asked):
    records: List[tuple] = []
    tasks: List[Any] = []
    monkeypatch.setattr(AuditLogger, "log_finops_metered", lambda *args, **_role: records.append(args[2:]))
    monkeypatch.setattr(app_state, "spawn_background_task", tasks.append)
    post(httpx_mock, {**chat("Say hello"), **({"stream_options": dict(ASKED)} if asked else {})})
    for task in tasks:
        asyncio.run(task)
    assert records == [("gpt-4o-mini-2024-07-18", 19, 10, 29)]


def test_a_client_that_asked_for_usage_gets_it_as_the_provider_sent_it(httpx_mock):
    body = {**chat("Say hello"), "stream_options": dict(ASKED)}
    response = post(httpx_mock, body)
    assert response.content == b"".join(provider_stream(body))
    assert events(response.text)[-1] == {**events(response.text)[-1], "choices": [], "usage": USAGE}


def test_the_operator_setting_keeps_the_usage_chunk_for_every_client(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "FINOPS_STREAM_USAGE_TO_ALL_CLIENTS", True)
    body = chat("Say hello")
    response = post(httpx_mock, body)
    assert response.content == b"".join(provider_stream({**body, "stream_options": dict(ASKED)}))


def test_legacy_completions_lose_the_added_usage_chunk_too(httpx_mock):
    body = {"prompt": "Say hello"}
    response = post(httpx_mock, body, path="/v1/completions", legacy=True)
    assert response.content == b"".join(provider_stream(body, legacy=True))


@pytest.mark.parametrize("shape", [
    {"usage_in_finish": True},  # usage on the finishing chunk, as Mistral or Groq send it
    {"azure_filter": True},  # Azure's first chunk: choices [] with prompt_filter_results
])
def test_chunks_that_only_look_like_the_usage_chunk_pass_unchanged(httpx_mock, shape):
    body = chat("Say hello")
    response = post(httpx_mock, body, **shape)
    assert response.content == without_added_usage(provider_stream({**body, "stream_options": dict(ASKED)}, **shape))
    if shape.get("usage_in_finish"):
        assert events(response.text)[-1]["usage"] == USAGE
    else:
        assert b"prompt_filter_results" in response.content


def test_a_choices_chunk_with_more_than_usage_is_kept(httpx_mock):
    lines = [b'data: {"id":"c","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":"stop"}]}\n\n',
             b'data: {"id":"c","object":"chat.completion.chunk","created":1,"model":"m","choices":[],"usage":{"total_tokens":3},"citations":["https://example.com/a"]}\n\n',
             b"data: [DONE]\n\n"]
    httpx_mock.add_response(method="POST", url=UPSTREAM + "/v1/chat/completions", stream=IteratorStream(lines),
                            headers={"content-type": "text/event-stream"})
    response = client.post("/v1/chat/completions", headers=KEY, json={"model": "m", "stream": True, **chat("hi")})
    assert response.content == b"".join(lines)


def test_a_provider_that_ignores_stream_options_is_passed_unchanged(httpx_mock):
    body = chat("Say hello")
    expected = b"".join(provider_stream(body))
    httpx_mock.add_response(method="POST", url=UPSTREAM + "/v1/chat/completions", stream=IteratorStream([expected]),
                            headers={"content-type": "text/event-stream"})
    response = client.post("/v1/chat/completions", headers=KEY, json={"model": "m", "stream": True, **body})
    assert response.content == expected


# --- R1: held text leaves inside the chunk that finishes its choice ------------------------


def assert_finishes_hold_everything(text: str) -> None:
    """No text for a choice after its finish, and every chunk carries the provider's envelope."""
    finished: set = set()
    for event in events(text):
        assert {"id", "object", "created", "model"} <= event.keys(), event
        for choice in event["choices"]:
            carried = (choice.get("delta") or {}).get("content") or (choice.get("delta") or {}).get("reasoning_content") or choice.get("text")
            assert not (choice["index"] in finished and carried), f"text after the finish: {event}"
            if choice.get("finish_reason"):
                finished.add(choice["index"])


@pytest.mark.parametrize("redaction", [True, False])
@pytest.mark.parametrize("finish", ["own-chunk", "with-text"])
def test_a_reply_ending_with_a_restored_value_has_it_before_the_finish(httpx_mock, monkeypatch, redaction, finish):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redaction)
    prompt = "Write to " + EMAIL
    for width in range(1, 40):
        httpx_mock.reset()
        stub.sent.clear()  # type: ignore[attr-defined]
        response = post(httpx_mock, chat(prompt), width=width, finish=finish)
        assert EMAIL not in json.dumps(stub.sent)  # type: ignore[attr-defined]
        assert said(response.text) == "Sure, " + prompt, width
        assert_finishes_hold_everything(response.text)


@pytest.mark.parametrize("redaction", [True, False])
def test_tool_arguments_ending_with_a_restored_value_keep_it(httpx_mock, monkeypatch, redaction):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redaction)
    prompt = "Write to " + EMAIL
    for width in (1, 5, 9):
        httpx_mock.reset()
        response = post(httpx_mock, chat(prompt), width=width, tool=True)
        assert json.loads(said(response.text, field="arguments")) == {"note": "Sure, " + prompt}


@pytest.mark.parametrize("redaction", [True, False])
def test_reasoning_and_several_choices_each_finish_with_their_own_text(httpx_mock, monkeypatch, redaction):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redaction)
    prompt = "Write to " + EMAIL
    for width in (1, 4, 7):
        httpx_mock.reset()
        response = post(httpx_mock, {**chat(prompt), "n": 2}, width=width, n=2, reasoning="Thinking about " + prompt)
        for index in (0, 1):
            assert said(response.text, index) == "Sure, " + prompt
        reasoning = said(response.text, 0, "reasoning_content")
        assert reasoning.startswith("Thinking about Write to ") and EMAIL not in json.dumps(stub.sent)  # type: ignore[attr-defined]
        if not redaction:
            # With response redaction on, held reasoning that ends with a restored value
            # comes out redacted, before this change as after it: a separate issue.
            assert reasoning == "Thinking about " + prompt
        assert_finishes_hold_everything(response.text)


# Built at run time, like the key: an address the model wrote, not one from the request.
MODEL_EMAIL = "zed.quorum" + "@" + "corp-example.net"


def finish_after_text(finishing_choice: Dict[str, Any]) -> List[bytes]:
    """One chunk of plain text (response redaction holds its tail), then the given finishing choice."""
    envelope = {"id": "chatcmpl-2", "object": "chat.completion.chunk", "created": 1733500000, "model": "gpt-4o-mini"}
    first = {"index": 0, "delta": {"content": "Here is the address you need"}, "logprobs": None, "finish_reason": None}
    return [f"data: {json.dumps({**envelope, 'choices': [choice]}, separators=(',', ':'))}\n\n".encode()
            for choice in (first, finishing_choice)] + [b"data: [DONE]\n\n"]


def post_frames(httpx_mock, frames: List[bytes]) -> httpx.Response:
    httpx_mock.add_response(method="POST", url=UPSTREAM + "/v1/chat/completions", stream=IteratorStream(frames),
                            headers={"content-type": "text/event-stream"})
    response = client.post("/v1/chat/completions", headers=KEY, json={"model": "m", "stream": True, **chat("Say hello")})
    assert response.status_code == 200, response.text
    return response


@pytest.mark.parametrize("finishing", [
    # The legacy functions API: arguments under delta.function_call.
    {"index": 0, "delta": {"function_call": {"arguments": json.dumps({"to": MODEL_EMAIL})}}, "finish_reason": "function_call"},
    {"index": 0, "delta": {}, "message": {"role": "assistant", "content": "mail " + MODEL_EMAIL}, "finish_reason": "stop"},
    {"index": 0, "delta": {}, "logprobs": {"content": [{"token": MODEL_EMAIL, "logprob": -0.1}]}, "finish_reason": "stop"},
], ids=["function_call", "message_content", "logprobs_content"])
def test_model_text_in_a_finishing_chunk_that_takes_held_text_is_still_redacted(httpx_mock, monkeypatch, finishing):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    response = post_frames(httpx_mock, finish_after_text(finishing))
    assert MODEL_EMAIL not in response.text
    assert said(response.text) == "Here is the address you need"
    assert_finishes_hold_everything(response.text)


def test_content_parts_in_a_finishing_chunk_are_kept(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    parts = [{"type": "text", "text": "mail " + MODEL_EMAIL}]
    response = post_frames(httpx_mock, finish_after_text(
        {"index": 0, "delta": {"content": parts}, "logprobs": None, "finish_reason": "stop"}))
    assert MODEL_EMAIL not in response.text
    finishing = [e for e in events(response.text) if e["choices"] and e["choices"][0].get("finish_reason")]
    kept = finishing[0]["choices"][0]["delta"]["content"]
    assert isinstance(kept, list) and kept[0]["type"] == "text" and kept[0]["text"].startswith("mail ")
    # The held text still reaches the client, at the end of the stream, as it did before.
    text = "".join(c["delta"]["content"] for e in events(response.text) for c in e["choices"]
                   if isinstance(c.get("delta", {}).get("content"), str))
    assert text == "Here is the address you need"


@pytest.mark.parametrize("redaction", [False, True])
@pytest.mark.parametrize("field", ["reasoning_details", "reasoning_details.summary", "reasoning", "reasoning_content"])
def test_held_reasoning_ending_with_a_restored_value_keeps_it(httpx_mock, monkeypatch, redaction, field):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redaction)
    envelope = {"id": "chatcmpl-3", "object": "chat.completion.chunk", "created": 1733500000, "model": "gpt-4o-mini"}

    def reasoning_then_ok(width: int):
        def answer(request: httpx.Request) -> httpx.Response:
            thought = "Thinking about " + json.loads(request.content)["messages"][-1]["content"]
            frames = []
            for i in range(0, len(thought), width):
                piece = thought[i:i + width]
                if field == "reasoning_details":
                    delta: Dict[str, Any] = {"reasoning_details": [{"type": "reasoning.text", "index": 0, "text": piece}]}
                elif field == "reasoning_details.summary":
                    delta = {"reasoning_details": [{"type": "reasoning.summary", "index": 0, "summary": piece}]}
                else:
                    delta = {field: piece}
                frames.append({**envelope, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]})
            frames.append({**envelope, "choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": "stop"}]})
            body = [f"data: {json.dumps(frame)}\n\n".encode() for frame in frames] + [b"data: [DONE]\n\n"]
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(body))
        return answer

    prompt = "Write to " + EMAIL
    for width in range(1, 25):
        httpx_mock.reset()
        httpx_mock.add_callback(reasoning_then_ok(width), method="POST", url=UPSTREAM + "/v1/chat/completions")
        response = client.post("/v1/chat/completions", headers=KEY, json={"model": "m", "stream": True, **chat(prompt)})
        got = ""
        for event in events(response.text):
            delta = event["choices"][0].get("delta") or {}
            if field.startswith("reasoning_details"):
                text_key = "summary" if field.endswith("summary") else "text"
                got += "".join(entry.get(text_key, "") for entry in delta.get("reasoning_details") or [])
            else:
                got += delta.get(field) or ""
        assert got == "Thinking about " + prompt, (width, got)
        assert_finishes_hold_everything(response.text)


def test_legacy_completions_finish_with_their_text(httpx_mock):
    prompt = "Write to " + EMAIL
    response = post(httpx_mock, {"prompt": prompt}, path="/v1/completions", legacy=True, width=5)
    assert said(response.text, field="text") == "Sure, " + prompt
    assert_finishes_hold_everything(response.text)


def test_a_stream_cut_off_before_its_finish_still_delivers_the_held_text(httpx_mock):
    prompt = "Write to " + EMAIL
    response = post(httpx_mock, chat(prompt), width=4, finish="none")
    assert said(response.text) == "Sure, " + prompt
    last = events(response.text)[-1]
    assert last["id"] == "chatcmpl-1" and last["object"] == "chat.completion.chunk"


# --- the real openai SDK, when the test environment has it ---------------------------------


def _sdk_client() -> Any:
    openai = pytest.importorskip("openai")
    from openai import _base_client

    transport_lib = getattr(_base_client, "httpx2", None) or _base_client.httpx

    class ToTheProxy(transport_lib.BaseTransport):  # type: ignore[name-defined, misc]
        def handle_request(self, request: Any) -> Any:
            reply = client.request(request.method, str(request.url), headers=dict(request.headers), content=request.read())
            return transport_lib.Response(reply.status_code, headers=dict(reply.headers), content=reply.content)

    return openai.OpenAI(api_key=KEY["Authorization"][7:], base_url="http://testserver/v1", max_retries=0,
                         http_client=transport_lib.Client(transport=ToTheProxy()))


def test_the_openai_quickstart_loop_completes(httpx_mock):
    sdk = _sdk_client()
    httpx_mock.add_callback(stub(), method="POST", url=UPSTREAM + "/v1/chat/completions", is_reusable=True)
    stream = sdk.chat.completions.create(model="gpt-4o-mini", stream=True, **chat("Say hello"))
    assert "".join(chunk.choices[0].delta.content or "" for chunk in stream) == "Sure, Say hello"


def test_the_openai_stream_helper_keeps_a_restored_value_at_the_end(httpx_mock):
    sdk = _sdk_client()
    httpx_mock.add_callback(stub(width=3), method="POST", url=UPSTREAM + "/v1/chat/completions", is_reusable=True)
    prompt = "Write to " + EMAIL
    with sdk.chat.completions.stream(model="gpt-4o-mini", **chat(prompt)) as stream:
        final = stream.get_final_completion()
    assert final.choices[0].message.content == "Sure, " + prompt
    assert EMAIL not in json.dumps(stub.sent)  # type: ignore[attr-defined]
