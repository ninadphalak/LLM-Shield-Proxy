"""The tokens a provider reports are counted once, whatever the reply format, streamed or not.

Before, only the OpenAI chat fields were read: an Anthropic, Responses or Gemini reply added
nothing to llm_shield_tokens_total, and a stream that repeats its running total was added up.
"""

from __future__ import annotations

import asyncio
import json
import time

import pytest
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from llm_shield_proxy.api import main
from llm_shield_proxy.api.main import app, app_state
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines.vault import Vault
from llm_shield_proxy.observability import metrics
from llm_shield_proxy.observability.audit import AuditLogger
from llm_shield_proxy.observability.usage_meter import UsageMeter
from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id
from llm_shield_proxy.streaming.streaming import rehydrate_sse_stream

CLIENT_KEY = "sk-proj-mock-key"
OPENAI, ANTHROPIC = "https://api.openai.com", "https://api.anthropic.com"
CHAT, MESSAGES, RESPONSES = "/v1/chat/completions", "/v1/messages", "/v1/responses"
GEMINI = "/v1beta/models/gemini-2.5-flash:"
SAY = [{"role": "user", "content": "hello"}]
USAGE_FIELDS = ("usage", "usageMetadata", "prompt_eval_count", "eval_count")

CLAUDE = {"input_tokens": 11, "cache_creation_input_tokens": 200, "cache_read_input_tokens": 3000, "output_tokens": 1}
CLAUDE_REPLY = {
    "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5", "stop_reason": "end_turn",
    "content": [{"type": "text", "text": "ok"}], "usage": {**CLAUDE, "output_tokens": 40},
}
CLAUDE_STREAM = [
    {"type": "message_start", "message": {**CLAUDE_REPLY, "content": [], "usage": CLAUDE}},
    {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
    {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}},
    {"type": "content_block_stop", "index": 0},
    {"type": "message_delta", "delta": {}, "usage": {"output_tokens": 25}},
    {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"input_tokens": None, "output_tokens": 40}},
    {"type": "message_stop"},
]
COUNTED_CLAUDE = ("claude-sonnet-4-5", 3211, 40, 3251)
RESPONSE = {
    "id": "resp_1", "object": "response", "status": "completed", "model": "gpt-5", "output": [],
    "usage": {"input_tokens": 12, "input_tokens_details": {"cached_tokens": 5}, "output_tokens": 7, "total_tokens": 19},
}
RESPONSE_STREAM = [
    {"type": "response.created", "response": {**RESPONSE, "status": "in_progress", "usage": None}},
    {"type": "response.output_text.delta", "item_id": "m", "output_index": 0, "content_index": 0, "delta": "ok"},
    {"type": "response.completed", "response": RESPONSE},
]


def _gemini(**usage):
    part = {"content": {"role": "model", "parts": [{"text": "ok"}]}, "index": 0}
    return {"candidates": [part], "modelVersion": "gemini-2.5-flash", **({"usageMetadata": usage} if usage else {})}


# Running totals, as Gemini sends them: each chunk repeats what came before.
GEMINI_STREAM = [
    _gemini(promptTokenCount=9, totalTokenCount=9),
    _gemini(promptTokenCount=9, candidatesTokenCount=2, thoughtsTokenCount=30, totalTokenCount=41),
    _gemini(promptTokenCount=9, candidatesTokenCount=6, thoughtsTokenCount=30, totalTokenCount=45),
]
COUNTED_GEMINI = ("gemini-2.5-flash", 9, 36, 45)

OLLAMA_LINE = {"model": "llama3.2", "message": {"role": "assistant", "content": "ok"}, "done": False}
OLLAMA_DONE = {**OLLAMA_LINE, "done": True, "prompt_eval_count": 8, "eval_count": 4}
CHAT_CHUNK = {"id": "c", "model": "gpt-4o", "choices": [{"index": 0, "delta": {"content": "ok"}}]}


def _running_total(completion):
    return {**CHAT_CHUNK, "usage": {"prompt_tokens": 10, "completion_tokens": completion, "total_tokens": 10 + completion}}


@pytest.fixture
def metered(monkeypatch, httpx_mock):
    """`metered(...)` sends one request and returns (reply, audit records, counts in the metric)."""
    names = ["virtual_key_id", "model", "type"]
    counter = metrics._TokensCounter("llm_shield_tokens_total", "tokens", names, registry=CollectorRegistry())
    records = []
    monkeypatch.setattr(metrics, "llm_shield_tokens_total", counter)
    monkeypatch.setattr(AuditLogger, "log_finops_metered", lambda *args, **role: records.append((*args, role)))

    def send(path, reply, upstream=OPENAI, expect=True, on=True, headers=None):
        monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", on)
        monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", upstream)
        stream = isinstance(reply, list) and not path.endswith(":streamGenerateContent")
        if stream:
            before, after = ("", "\n") if "api/chat" in path else ("data: ", "\n\n")
            body = "".join(before + json.dumps(event) + after for event in reply)
            httpx_mock.add_response(headers={"content-type": "text/event-stream"}, content=body.encode())
        else:
            httpx_mock.add_response(json=reply)
        with TestClient(app) as client:  # one event loop, so the counting task outlives its request
            body = {"model": "claude-sonnet-4-5", "max_tokens": 9, "messages": SAY, "input": "hello", "contents": [{"parts": [{"text": "hello"}]}]}
            answer = client.post(path, headers={"Authorization": f"Bearer {CLIENT_KEY}", **(headers or {})}, json={**body, "stream": stream})
            assert answer.status_code == 200, answer.text
            deadline = time.monotonic() + (10 if expect else 0.3)
            while not records and time.monotonic() < deadline:
                time.sleep(0.01)
            time.sleep(0.05)  # a second record would come here
        return answer, records, {key[1:]: child._value.get() for key, child in counter._metrics.items()}

    return send


CASES = {
    "messages": (MESSAGES, CLAUDE_REPLY, OPENAI, COUNTED_CLAUDE),
    "messages-streamed": (MESSAGES, CLAUDE_STREAM, OPENAI, COUNTED_CLAUDE),
    "converted": (CHAT, CLAUDE_REPLY, ANTHROPIC, COUNTED_CLAUDE),
    "converted-streamed": (CHAT, CLAUDE_STREAM, ANTHROPIC, COUNTED_CLAUDE),
    "responses": (RESPONSES, RESPONSE, OPENAI, ("gpt-5", 12, 7, 19)),
    "responses-streamed": (RESPONSES, RESPONSE_STREAM, OPENAI, ("gpt-5", 12, 7, 19)),
    "responses-compact": (RESPONSES + "/compact", RESPONSE, OPENAI, ("gpt-5", 12, 7, 19)),
    "gemini": (GEMINI + "generateContent", GEMINI_STREAM[-1], OPENAI, COUNTED_GEMINI),
    "gemini-sse": (GEMINI + "streamGenerateContent?alt=sse", GEMINI_STREAM, OPENAI, COUNTED_GEMINI),
    "gemini-array": (GEMINI + "streamGenerateContent", GEMINI_STREAM, OPENAI, COUNTED_GEMINI),
    "ollama": ("/api/chat", [OLLAMA_LINE, OLLAMA_DONE], OPENAI, ("llama3.2", 8, 4, 12)),
    "chat": (CHAT, {**CHAT_CHUNK, "usage": _running_total(5)["usage"]}, OPENAI, ("gpt-4o", 10, 5, 15)),
    "gemini-path-openai-reply": (GEMINI + "generateContent", {**CHAT_CHUNK, "usage": _running_total(5)["usage"]}, OPENAI, ("gpt-4o", 10, 5, 15)),
    # Some servers send the running total on every chunk.
    "chat-running-totals": (CHAT, [_running_total(n) for n in (1, 3, 5)], OPENAI, ("gpt-4o", 10, 5, 15)),
}


@pytest.mark.parametrize("path, reply, upstream, counted", CASES.values(), ids=CASES)
def test_the_reported_tokens_are_counted_once(metered, path, reply, upstream, counted):
    _, records, metric = metered(path, reply, upstream)

    model, prompt, completion, total = counted
    assert [record[1:-1] for record in records] == [(get_virtual_key_id(CLIENT_KEY), model, prompt, completion, total)]
    assert metric == {(model, "prompt"): prompt, (model, "completion"): completion}


def _without_usage(reply):
    if isinstance(reply, list):
        return [_without_usage(event) for event in reply]
    return {k: _without_usage(v) if isinstance(v, dict) else v for k, v in reply.items() if k not in USAGE_FIELDS}


@pytest.mark.parametrize("path, reply, upstream, _counted", CASES.values(), ids=CASES)
def test_a_reply_without_usage_counts_nothing(metered, path, reply, upstream, _counted):
    _, records, metric = metered(path, _without_usage(reply), upstream, expect=False)

    assert records == [] and metric == {}


@pytest.mark.parametrize("name", ["messages", "chat", "messages-streamed", "responses-streamed", "gemini-sse", "ollama"])
def test_metering_changes_no_byte_and_off_means_off(metered, name):
    metering_on, records, _ = metered(*CASES[name][:3])
    records.clear()
    metering_off, records, _ = metered(*CASES[name][:3], expect=False, on=False)

    assert metering_on.content == metering_off.content
    assert records == []


@pytest.mark.parametrize("mode", ["SCRUB", "HMAC", "STRUCTURAL_TAG"])
def test_a_stream_is_counted_for_the_callers_key_in_every_masking_mode(metered, mode):
    _, [record], _ = metered(MESSAGES, CLAUDE_STREAM, headers={"X-Shield-Masking-Mode": mode})

    assert record[1] == get_virtual_key_id(CLIENT_KEY)


@pytest.mark.parametrize("name", ["messages", "messages-streamed", "chat-running-totals", "gemini-sse"])
def test_the_record_names_the_callers_role(metered, monkeypatch, name):
    apply_policy = main.enforce_key_policy

    async def as_team_a(request, *args):
        outcome = await apply_policy(request, *args)
        request.state.applied_role_name = "team-a"
        return outcome

    monkeypatch.setattr(main, "enforce_key_policy", as_team_a)
    _, [record], _ = metered(*CASES[name][:3])

    assert record[-1] == {"applied_role_name": "team-a"}


@pytest.mark.parametrize("bad", ["12", -5, 1.5, True, 4111111111111111, None, [1]], ids=repr)
def test_a_value_that_is_no_count_is_ignored(bad):
    meter = UsageMeter("anthropic", "k", None)
    meter.read(CLAUDE_STREAM[0])
    assert meter._counts() == (3211, 1, 3212)  # what a stream that is cut here reports
    meter.read({"type": "message_delta", "usage": {"input_tokens": bad, "cache_read_input_tokens": bad, "output_tokens": 40}})
    assert meter._counts() == (3211, 40, 3251)  # the good counts stay


@pytest.mark.parametrize("on", [True, False])
def test_a_stream_through_the_envoy_listener_is_counted_for_the_vaults_key(monkeypatch, on):
    """The listener gives the stream reader no meter, so the reader makes one."""
    records, tasks = [], []
    monkeypatch.setattr(settings, "ENABLE_FINOPS_METERING", on)
    monkeypatch.setattr(AuditLogger, "log_finops_metered", lambda *args, **role: records.append(args))
    monkeypatch.setattr(app_state, "spawn_background_task", tasks.append)

    async def read():
        async def events():
            for event in CLAUDE_STREAM:
                yield f"data: {json.dumps(event)}\n\n".encode()

        async for _ in rehydrate_sse_stream(events(), Vault(virtual_key_id="k"), path="v1/messages", client_format="anthropic"):
            pass
        for task in tasks:
            await task

    asyncio.run(read())
    assert [record[1:] for record in records] == ([("k", *COUNTED_CLAUDE)] if on else [])


@pytest.mark.parametrize("part", [1, "usage", None, [CLAUDE_REPLY], {"usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}], ids=repr)
def test_a_part_that_is_no_object_and_a_total_of_zero_count_nothing(part):
    meter = UsageMeter("openai", "k", None)
    meter.read(part)
    assert not meter.has_usage


def test_the_record_is_written_when_the_metric_fails(monkeypatch):
    records = []
    monkeypatch.setattr(AuditLogger, "log_finops_metered", lambda *args, **role: records.append(args[2:]))
    monkeypatch.setattr(metrics, "llm_shield_tokens_total", None)
    meter = UsageMeter("responses", "k", None)
    meter.read(RESPONSE)
    meter.write()
    assert records == [("gpt-5", 12, 7, 19)]
