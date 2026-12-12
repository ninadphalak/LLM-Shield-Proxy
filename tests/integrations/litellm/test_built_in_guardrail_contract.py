"""LiteLLM's own `llm_shield_proxy` guardrail against the Shield in this checkout.

LiteLLM 1.106.0 and later ship a built-in guardrail, `guardrail: llm_shield_proxy` in a
LiteLLM config. The other files here test our example wirings; this one
imports LiteLLM's module, builds it from `examples/integrations/litellm/config.builtin.yaml`
the way LiteLLM's proxy does, and runs its hooks. Its calls to `/v1/guard/*` go through
LiteLLM's own HTTP handler to this checkout's app, in process. No provider is called: a test
reads the request after the pre-call hook and hands the post-call hook a reply. Most cases
call the guardrail's hooks directly. One goes through LiteLLM's proxy dispatch
(`ProxyLogging`), where LiteLLM decides whether a guardrail's change is kept.

Skipped when litellm[proxy] is not installed (the main suite has no LiteLLM). The
`litellm-contract` workflow sets LITELLM_BUILT_IN_GUARDRAIL_REQUIRED=true, and there a
missing module fails the run instead.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
from pathlib import Path

import httpx
import pytest
import yaml

from llm_shield_proxy.api import guard_router
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

try:
    import litellm
    from litellm.caching.caching import DualCache
    from litellm.exceptions import GuardrailRaisedException
    from litellm.llms.custom_httpx.http_handler import AsyncHTTPHandler
    from litellm.proxy._types import UserAPIKeyAuth
    from litellm.proxy.guardrails.guardrail_hooks.llm_shield_proxy import LLMShieldProxyGuardrail
    from litellm.proxy.guardrails.guardrail_registry import IN_MEMORY_GUARDRAIL_HANDLER
    from litellm.proxy.utils import ProxyLogging
    from litellm.types.utils import Delta, ModelResponse, ModelResponseStream, StreamingChoices
except ImportError:
    if os.environ.get("LITELLM_BUILT_IN_GUARDRAIL_REQUIRED") == "true":
        raise
    pytest.skip("needs litellm[proxy] 1.106.0 or later", allow_module_level=True)

CONFIG = Path(__file__).resolve().parents[3] / "examples" / "integrations" / "litellm" / "config.builtin.yaml"
EMAIL = "maria.lopez@example.org"
PREFIX, SUFFIX = "Please write to ", " today."


@pytest.fixture
def shield_key(monkeypatch):
    key = "contract-" + secrets.token_hex(16)
    monkeypatch.setattr(settings, "VALID_VIRTUAL_KEYS", key)
    monkeypatch.setattr(settings, "_valid_virtual_keys_set", frozenset({key}))
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", False)
    return key


@pytest.fixture
def shield_calls():
    return []


def build(monkeypatch, shield_calls, env_key, *, base_url=None):
    """One guardrail from config.builtin.yaml, through LiteLLM's guardrail registry."""
    if env_key is None:
        monkeypatch.delenv("LLM_SHIELD_PROXY_API_KEY", raising=False)
    else:
        monkeypatch.setenv("LLM_SHIELD_PROXY_API_KEY", env_key)
    entry = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))["guardrails"][0]
    # A fresh name per test: the registry caches a guardrail by name.
    entry["guardrail_name"] = f"{entry['guardrail_name']}-{secrets.token_hex(4)}"
    IN_MEMORY_GUARDRAIL_HANDLER.initialize_guardrail(guardrail=entry, source="config")
    built = [
        cb
        for cb in litellm.callbacks
        if isinstance(cb, LLMShieldProxyGuardrail) and cb.guardrail_name == entry["guardrail_name"]
    ]
    assert len(built) == 1
    guardrail = built[0]
    litellm.callbacks.remove(guardrail)
    assert guardrail.api_base == "http://localhost:8000"

    async def recording_app(scope, receive, send):
        if scope["type"] == "http":
            shield_calls.append(scope["path"])
        await app(scope, receive, send)

    if base_url is None:
        guardrail.async_handler = AsyncHTTPHandler(transport=httpx.ASGITransport(app=recording_app))
    else:
        guardrail.api_base = base_url  # LiteLLM's own HTTP client, to a real closed port
    return guardrail


@pytest.fixture
def guardrail(monkeypatch, shield_key, shield_calls):
    return build(monkeypatch, shield_calls, shield_key)


def request(*messages):
    return {"model": "my-model", "messages": [dict(m) for m in messages], "metadata": {}}


def user(text):
    return {"role": "user", "content": text}


async def pre_call(guardrail, data):
    return await guardrail.async_pre_call_hook(
        user_api_key_dict=UserAPIKeyAuth(), cache=DualCache(), data=data, call_type="acompletion"
    )


async def post_call(guardrail, data, reply):
    return await guardrail.async_post_call_success_hook(data=data, user_api_key_dict=UserAPIKeyAuth(), response=reply)


def reply_with(content=None, tool_arguments=None):
    message = {"role": "assistant", "content": content}
    if tool_arguments is not None:
        message["tool_calls"] = [
            {"id": "call_1", "type": "function", "function": {"name": "send_mail", "arguments": tool_arguments}}
        ]
    return ModelResponse(choices=[{"index": 0, "message": message, "finish_reason": "stop"}])


def stand_in(data, at=-1):
    """The value the provider got in place of EMAIL, in message `at`."""
    sent = data["messages"][at]["content"]
    assert sent.startswith(PREFIX) and sent.endswith(SUFFIX)
    return sent[len(PREFIX) : len(sent) - len(SUFFIX)]


def test_the_guardrail_under_test_is_litellms_own_module(guardrail):
    module = type(guardrail).__module__
    assert module == "litellm.proxy.guardrails.guardrail_hooks.llm_shield_proxy.llm_shield_proxy"
    assert Path(litellm.__file__).parent in Path(type(guardrail).__init__.__code__.co_filename).parents


async def test_pre_call_redacts_and_post_call_restores(guardrail, shield_calls):
    data = request(user(PREFIX + EMAIL + SUFFIX))
    await pre_call(guardrail, data)
    assert EMAIL not in json.dumps(data, default=str)
    placeholder = stand_in(data)
    assert placeholder

    arguments = json.dumps({"to": placeholder})
    reply = await post_call(guardrail, data, reply_with("I will write to " + placeholder, arguments))
    message = reply.choices[0].message
    assert message.content == "I will write to " + EMAIL
    assert json.loads(message.tool_calls[0].function.arguments) == {"to": EMAIL}
    assert shield_calls == ["/v1/guard/redact", "/v1/guard/rehydrate"]


async def test_litellm_proxy_dispatch_keeps_the_redaction_and_the_restore(guardrail, shield_calls):
    """Through LiteLLM's proxy dispatch, as a request to the LiteLLM proxy runs the guardrail.
    LiteLLM decides there whether the guardrail's change to the request and the reply is kept."""
    proxy_logging = ProxyLogging(user_api_key_cache=DualCache())
    litellm.callbacks.append(guardrail)
    try:
        data = request(user(PREFIX + EMAIL + SUFFIX))
        sent = await proxy_logging.pre_call_hook(user_api_key_dict=UserAPIKeyAuth(), data=data, call_type="completion")
        sent = sent or data
        assert EMAIL not in json.dumps(sent, default=str)
        placeholder = stand_in(sent)
        reply = await proxy_logging.post_call_success_hook(
            data=sent, response=reply_with("OK " + placeholder), user_api_key_dict=UserAPIKeyAuth()
        )
        assert reply.choices[0].message.content == "OK " + EMAIL
    finally:
        litellm.callbacks.remove(guardrail)
    assert shield_calls == ["/v1/guard/redact", "/v1/guard/rehydrate"]


async def test_streamed_reply_is_restored_with_the_stand_in_cut_across_chunks(guardrail, shield_calls):
    data = request(user(PREFIX + EMAIL + SUFFIX))
    await pre_call(guardrail, data)
    placeholder = stand_in(data)
    text = "Sent to " + placeholder + ", done."
    pieces = [text[i : i + 3] for i in range(0, len(text), 3)]
    assert len(placeholder) > 6  # so at least one chunk boundary falls inside it

    async def provider_stream():
        for n, piece in enumerate(pieces):
            last = n == len(pieces) - 1
            yield ModelResponseStream(
                choices=[StreamingChoices(index=0, delta=Delta(content=piece), finish_reason="stop" if last else None)]
            )

    out = []
    async for chunk in guardrail.async_post_call_streaming_iterator_hook(
        user_api_key_dict=UserAPIKeyAuth(), response=provider_stream(), request_data=data
    ):
        for choice in chunk.choices:
            out.append(choice.delta.content or "")
    assert "".join(out) == "Sent to " + EMAIL + ", done."
    assert "/v1/guard/rehydrate/stream" in shield_calls


async def test_a_value_from_turn_one_is_restored_in_turn_three(guardrail):
    first = request(user(PREFIX + EMAIL + SUFFIX))
    await pre_call(guardrail, first)
    turn_one = stand_in(first)
    answer = (await post_call(guardrail, first, reply_with("Noted: " + turn_one))).choices[0].message.content
    assert answer == "Noted: " + EMAIL

    # The client resends the whole conversation, with the values it holds.
    third = request(
        user(PREFIX + EMAIL + SUFFIX),
        {"role": "assistant", "content": answer},
        user("Which address did I give you?"),
    )
    await pre_call(guardrail, third)
    assert EMAIL not in json.dumps(third, default=str)
    seen = stand_in(third, at=0)
    reply = await post_call(guardrail, third, reply_with("You gave " + seen))
    assert reply.choices[0].message.content == "You gave " + EMAIL


@pytest.mark.xfail(
    strict=False,
    reason="LiteLLM's guardrail opens a new vault for every request, so a stand-in the provider "
    "kept from an earlier request (previous_response_id, a stored thread) is not restored",
)
async def test_a_stand_in_the_provider_kept_from_turn_one_is_restored_in_turn_three(guardrail):
    first = request(user(PREFIX + EMAIL + SUFFIX))
    await pre_call(guardrail, first)
    turn_one = stand_in(first)
    third = request(user("Which address did I give you?"))
    await pre_call(guardrail, third)
    reply = await post_call(guardrail, third, reply_with("You gave " + turn_one))
    assert reply.choices[0].message.content == "You gave " + EMAIL


async def test_a_request_without_personal_data_passes_unchanged(guardrail):
    data = request(user("What is the capital of France?"))
    before = json.loads(json.dumps(data["messages"]))
    await pre_call(guardrail, data)
    assert data["messages"] == before
    reply = await post_call(guardrail, data, reply_with("Paris."))
    assert reply.choices[0].message.content == "Paris."


@pytest.mark.xfail(
    strict=False,
    reason="a stand-in right after a JSON escape such as \\n is not restored by /v1/guard/rehydrate yet",
)
async def test_tool_arguments_with_a_stand_in_right_after_an_escape_are_restored(guardrail):
    data = request(user(PREFIX + EMAIL + SUFFIX))
    await pre_call(guardrail, data)
    arguments = json.dumps({"body": "Hi,\n" + stand_in(data)})
    reply = await post_call(guardrail, data, reply_with(None, arguments))
    assert json.loads(reply.choices[0].message.tool_calls[0].function.arguments) == {"body": "Hi,\n" + EMAIL}


# --- failure paths: each must block, never let the value through -------------------------


def _closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _assert_blocked(guardrail, message):
    data = request(user(PREFIX + EMAIL + SUFFIX))
    with pytest.raises(GuardrailRaisedException) as raised:
        await pre_call(guardrail, data)
    assert message in str(raised.value)


async def test_shield_not_reachable_blocks_the_request(monkeypatch, shield_key, shield_calls):
    guardrail = build(monkeypatch, shield_calls, shield_key, base_url=f"http://127.0.0.1:{_closed_port()}")
    await _assert_blocked(guardrail, "LLM Shield Proxy is unreachable; blocking the request.")


async def test_wrong_key_blocks_the_request(monkeypatch, shield_key, shield_calls):
    guardrail = build(monkeypatch, shield_calls, "not-" + shield_key)
    await _assert_blocked(guardrail, "LLM Shield Proxy returned 401; blocking the request.")


async def test_missing_key_blocks_the_request(monkeypatch, shield_key, shield_calls):
    guardrail = build(monkeypatch, shield_calls, None)
    await _assert_blocked(guardrail, "LLM Shield Proxy returned 401; blocking the request.")


@pytest.mark.parametrize("too_big", ["texts", "chars"])
async def test_a_request_over_the_guard_bounds_is_blocked(guardrail, too_big):
    if too_big == "texts":
        data = request(*[user(f"line {n}") for n in range(guard_router.MAX_TEXTS_PER_REQUEST + 1)])
    else:
        data = request(user(EMAIL + " " + "x" * guard_router.MAX_TOTAL_TEXT_CHARS))
    with pytest.raises(GuardrailRaisedException) as raised:
        await pre_call(guardrail, data)
    assert "LLM Shield Proxy returned 413; blocking the request." in str(raised.value)
