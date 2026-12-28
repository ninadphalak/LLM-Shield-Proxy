"""A non-streamed reply gets the caller's values back in every string it holds.

Before, the restore followed a list of known shapes (chat choices, Anthropic blocks, Responses
output items, Gemini and Ollama text and tool arguments). A reply from another provider kept
the stand-ins: Cohere v2 text, tool-call arguments and citations, Bedrock Converse, any field a
provider adds. These tests send a request through the proxy to a stub provider that answers with
the stand-ins it received, in each of those shapes, and check what the client gets.
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any, Callable, Dict, Tuple

import httpx
import pytest
from fastapi.testclient import TestClient

import llm_shield_proxy.api.main as main_module
from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings

client = TestClient(app)

UPSTREAM = "https://api.openai.com"
EMAIL = "jane.doe.4821@example.com"
CARD = "4111111111111111"
# A value whose restore must be escaped inside JSON text: a quote and a backslash.
QUOTED_EMAIL = 'o"brien\\x@example.com'
PROMPT = f"Email {EMAIL} and charge card {CARD} today"
TEMPLATE = re.compile(r"Email (.+?) and charge card (.+?) today")
# Built at run time: a key-shaped literal is not written into the repository.
AUTH = {"Authorization": "Bearer " + "sk-" + "proj-" + "every-field-test-key"}


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)


def _strings(node: Any):
    if isinstance(node, dict):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)
    elif isinstance(node, str):
        yield node


def stand_ins(request: httpx.Request) -> Tuple[str, str]:
    """The stand-ins the provider received for EMAIL and CARD."""
    sent = request.content.decode()
    assert EMAIL not in sent and CARD not in sent, sent
    for text in _strings(json.loads(sent)):
        match = TEMPLATE.search(text)
        if match:
            return match.group(1), match.group(2)
    raise AssertionError(f"no stand-ins in {sent}")


def exchange(path: str, body: Dict[str, Any], reply: Callable[[str, str], Any], httpx_mock) -> httpx.Response:
    """Posts `body` through the proxy; the provider answers `reply(email stand-in, card stand-in)`."""
    httpx_mock.add_callback(
        lambda request: httpx.Response(200, json=reply(*stand_ins(request))), method="POST", url=UPSTREAM + path
    )
    return client.post(path, headers=AUTH, json=body)


def cohere_reply(email: str, card: str) -> Dict[str, Any]:
    return {
        "id": "c0here-1",
        "finish_reason": "TOOL_CALL",
        "message": {
            "role": "assistant",
            "content": [{"type": "text", "text": f"Email {email} and charge card {card} today"}],
            "tool_plan": f"I will mail {email}.",
            "tool_calls": [{"id": "tc_1", "type": "function",
                            "function": {"name": "send_email", "arguments": json.dumps({"to": email, "card": card})}}],
            "citations": [{"start": 6, "end": 30, "text": email, "type": "TEXT_CONTENT",
                           "sources": [{"type": "document", "id": "doc_1", "document": {"snippet": f"Owner {email}"}}]}],
        },
        "usage": {"billed_units": {"input_tokens": 5, "output_tokens": 9}},
    }


def test_a_cohere_v2_reply_gets_its_text_tool_arguments_and_citations_back(httpx_mock):
    response = exchange("/v2/chat", {"model": "command-r-plus", "messages": [{"role": "user", "content": PROMPT}]},
                        cohere_reply, httpx_mock)

    assert response.status_code == 200, response.text
    message = response.json()["message"]
    assert message["content"][0]["text"] == PROMPT
    assert message["tool_plan"] == f"I will mail {EMAIL}."
    assert json.loads(message["tool_calls"][0]["function"]["arguments"]) == {"to": EMAIL, "card": CARD}
    assert message["citations"][0]["text"] == EMAIL
    assert message["citations"][0]["sources"][0]["document"]["snippet"] == f"Owner {EMAIL}"
    # What the provider sent that holds no stand-in goes back as sent.
    assert response.json()["usage"] == {"billed_units": {"input_tokens": 5, "output_tokens": 9}}
    assert message["tool_calls"][0]["id"] == "tc_1"


def test_a_bedrock_converse_reply_is_restored(httpx_mock):
    path = "/model/anthropic.claude-3-5-sonnet-20240620-v1:0/converse"

    def reply(email: str, card: str) -> Dict[str, Any]:
        return {
            "output": {"message": {"role": "assistant", "content": [
                {"text": f"Email {email} and charge card {card} today"},
                {"toolUse": {"toolUseId": "tooluse_1", "name": "send_email", "input": {"to": email}}},
                {"reasoningContent": {"reasoningText": {"text": f"Mail {email}", "signature": f"EqQB/{email}/sig=="}}},
                {"reasoningContent": {"redactedContent": f"AQID/{card}/=="}},
            ]}},
            "stopReason": "tool_use",
            "usage": {"inputTokens": 5, "outputTokens": 9, "totalTokens": 14},
        }

    response = exchange(path, {"messages": [{"role": "user", "content": [{"text": PROMPT}]}]}, reply, httpx_mock)

    assert response.status_code == 200, response.text
    content = response.json()["output"]["message"]["content"]
    assert content[0]["text"] == PROMPT
    assert content[1]["toolUse"]["input"] == {"to": EMAIL}
    assert content[2]["reasoningContent"]["reasoningText"]["text"] == f"Mail {EMAIL}"
    # The reasoning signature and redacted reasoning go back as the provider sent them.
    email, card = stand_ins(httpx_mock.get_requests()[0])
    assert content[2]["reasoningContent"]["reasoningText"]["signature"] == f"EqQB/{email}/sig=="
    assert content[3]["reasoningContent"]["redactedContent"] == f"AQID/{card}/=="


def test_a_value_under_a_key_no_provider_documents_is_restored(httpx_mock):
    def reply(email: str, card: str) -> Dict[str, Any]:
        return {"result": {"answer_v7": [{"said": f"Email {email} and charge card {card} today"}]},
                "as_json": json.dumps({"who": email}), "model": "made-up-1"}

    response = exchange("/v1/made-up/generate", {"model": "made-up-1", "prompt": PROMPT}, reply, httpx_mock)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["result"]["answer_v7"][0]["said"] == PROMPT
    assert json.loads(body["as_json"]) == {"who": EMAIL}
    assert body["model"] == "made-up-1"


def test_json_text_stays_parseable_when_the_value_holds_a_quote_and_a_backslash(httpx_mock):
    prompt = f"Email {QUOTED_EMAIL} and charge card {CARD} today"

    def reply(email: str, card: str) -> Dict[str, Any]:
        text = json.dumps({"to": email, "card": card})
        return {"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
                "x_tool_input": text}

    response = exchange("/v1/chat/completions", {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": prompt}],
                                                  "response_format": {"type": "json_object"}}, reply, httpx_mock)

    assert response.status_code == 200, response.text
    body = response.json()
    assert json.loads(body["choices"][0]["message"]["content"]) == {"to": QUOTED_EMAIL, "card": CARD}
    assert json.loads(body["x_tool_input"]) == {"to": QUOTED_EMAIL, "card": CARD}


def test_sealed_anthropic_fields_go_back_byte_for_byte(httpx_mock, monkeypatch):
    def reply(email: str, card: str) -> Dict[str, Any]:
        sealed = f"Eq{email}sealed=="
        return {"id": "msg_1", "type": "message", "role": "assistant", "content": [
            {"type": "thinking", "thinking": f"Mail {email}", "signature": sealed},
            {"type": "redacted_thinking", "data": sealed},
            {"type": "text", "text": f"Email {email} and charge card {card} today",
             "citations": [{"type": "char_location", "cited_text": email, "document_title": f"Card {card}",
                            "start_char_index": 0, "end_char_index": 9},
                           {"type": "web_search_result_location", "cited_text": email, "url": "https://x.example",
                            "encrypted_index": f"Eo8B/{email}/x=="}]},
            {"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1",
             "content": [{"type": "web_search_result", "title": f"About {email}", "url": "https://x.example",
                          "encrypted_content": sealed}]},
        ], "stop_reason": "end_turn"}

    httpx_mock.add_callback(lambda request: httpx.Response(200, json=reply(*stand_ins(request))),
                            method="POST", url="https://api.anthropic.com/v1/messages")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com")
    response = client.post("/v1/messages", headers={"x-api-key": "sk-" + "ant-" + "every-field-test-key",
                                                    "anthropic-version": "2023-06-01"},
                           json={"model": "claude-sonnet-4-5", "max_tokens": 64, "messages": [{"role": "user", "content": PROMPT}]})

    assert response.status_code == 200, response.text
    email = stand_ins(httpx_mock.get_requests()[0])[0]
    sealed = f"Eq{email}sealed=="
    thinking, redacted, text, search = response.json()["content"]
    assert thinking == {"type": "thinking", "thinking": f"Mail {EMAIL}", "signature": sealed}
    assert redacted["data"] == sealed
    assert text["text"] == PROMPT
    assert text["citations"][0]["cited_text"] == EMAIL
    assert text["citations"][0]["document_title"] == f"Card {CARD}"
    assert text["citations"][1]["cited_text"] == EMAIL
    assert text["citations"][1]["encrypted_index"] == f"Eo8B/{email}/x=="
    assert search["content"][0]["title"] == f"About {EMAIL}"
    assert search["content"][0]["encrypted_content"] == sealed


def test_a_tool_argument_named_like_a_sealed_field_is_restored(httpx_mock, monkeypatch):
    # The keys of a tool's arguments are the caller's names: nothing there is sealed.
    def reply(email: str, card: str) -> Dict[str, Any]:
        return {"id": "msg_2", "type": "message", "role": "assistant", "stop_reason": "tool_use", "content": [
            {"type": "tool_use", "id": "toolu_1", "name": "store",
             "input": {"encrypted_content": email, "item": {"type": "thinking", "signature": card}}},
        ]}

    httpx_mock.add_callback(lambda request: httpx.Response(200, json=reply(*stand_ins(request))),
                            method="POST", url="https://api.anthropic.com/v1/messages")
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com")
    response = client.post("/v1/messages", headers={"x-api-key": "sk-" + "ant-" + "every-field-test-key",
                                                    "anthropic-version": "2023-06-01"},
                           json={"model": "claude-sonnet-4-5", "max_tokens": 64, "messages": [{"role": "user", "content": PROMPT}]})

    assert response.status_code == 200, response.text
    assert response.json()["content"][0]["input"] == {"encrypted_content": EMAIL, "item": {"type": "thinking", "signature": CARD}}


def test_a_one_way_value_is_not_restored_in_any_field(httpx_mock):
    secret = "ops.lead@corp.example"
    body = {"model": "command-r-plus", "messages": [
        {"role": "system", "content": f"Escalate to {secret}."},
        {"role": "user", "content": PROMPT},
    ]}

    def reply(request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)
        system = sent["messages"][0]["content"]
        assert secret not in system
        email, card = stand_ins(request)
        return httpx.Response(200, json={"message": {"content": [{"type": "text", "text": system}],
                                                     "citations": [{"text": system}]},
                                         "anything": {"else": system}, "said": f"Email {email} today"})

    httpx_mock.add_callback(reply, method="POST", url=UPSTREAM + "/v2/chat")
    response = client.post("/v2/chat", headers=AUTH, json=body)

    assert response.status_code == 200, response.text
    assert secret not in response.text
    assert response.json()["said"] == f"Email {EMAIL} today"


def test_a_reply_repeating_one_stand_in_past_the_budget_gets_a_502(httpx_mock, monkeypatch):
    monkeypatch.setattr(main_module, "MAX_REHYDRATED_REPLY_BYTES", 4096)

    def reply(email: str, card: str) -> Dict[str, Any]:
        return {"message": {"content": [{"type": "text", "text": "ok"}]}, "unknown": [" ".join([email] * 50) for _ in range(10)]}

    response = exchange("/v2/chat", {"model": "command-r-plus", "messages": [{"role": "user", "content": PROMPT}]},
                        reply, httpx_mock)

    assert response.status_code == 502, response.text
    assert EMAIL not in response.text


@pytest.mark.parametrize("path", ["/v1/images/generations", "/v1/chat/completions"])
def test_a_string_longer_than_the_budget_with_no_stand_in_goes_back_as_sent(httpx_mock, monkeypatch, path):
    # An image or audio string can be longer than what a restore may add; it holds no stand-in.
    monkeypatch.setattr(main_module, "MAX_REHYDRATED_REPLY_BYTES", 4096)
    blob = "iVBORw0KGgo" + "A" * 6000 + "=="

    def reply(email: str, card: str) -> Dict[str, Any]:
        return {"created": 1, "data": [{"b64_json": blob, "revised_prompt": f"Email {email} and charge card {card} today"}],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": f"Email {email} today"}}]}

    response = exchange(path, {"model": "gpt-image-1", "prompt": PROMPT}, reply, httpx_mock)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["data"][0]["b64_json"] == blob
    assert body["data"][0]["revised_prompt"] == PROMPT
    assert body["choices"][0]["message"]["content"] == f"Email {EMAIL} today"


def test_the_non_post_path_keeps_sealed_fields_and_json_text(httpx_mock):
    # A PUT body is scanned like a POST body; its reply is restored by the same walk.
    prompt = f"Email {QUOTED_EMAIL} and charge card {CARD} today"

    def reply(request: httpx.Request) -> httpx.Response:
        email, card = stand_ins(request)
        return httpx.Response(200, json={"id": "resp_1", "object": "response", "output": [
            {"type": "reasoning", "id": "rs_1", "encrypted_content": f"gAAA+{email}+==",
             "summary": [{"type": "summary_text", "text": card}]},
            {"type": "function_call", "id": "fc_1", "call_id": "c1", "name": "f", "arguments": json.dumps({"to": email})},
        ]})

    httpx_mock.add_callback(reply, method="PUT", url=UPSTREAM + "/v1/responses/resp_1")

    response = client.put("/v1/responses/resp_1", headers=AUTH, json={"note": prompt})

    assert response.status_code == 200, response.text
    email = stand_ins(httpx_mock.get_requests()[0])[0]
    reasoning, call = response.json()["output"]
    assert reasoning["encrypted_content"] == f"gAAA+{email}+=="
    assert reasoning["summary"][0]["text"] == CARD
    assert json.loads(call["arguments"]) == {"to": QUOTED_EMAIL}


def test_a_reply_without_stand_ins_goes_back_unchanged(httpx_mock):
    sent = {"id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": "gpt-4o-mini",
            "choices": [{"index": 0, "finish_reason": "stop", "logprobs": None,
                         "message": {"role": "assistant", "content": "{\"a\": [1, 2]}", "refusal": None}}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}, "x_extra": {"n": 1.5, "ok": True}}
    httpx_mock.add_callback(lambda request: httpx.Response(200, json=sent), method="POST", url=UPSTREAM + "/v1/chat/completions")

    response = client.post("/v1/chat/completions", headers=AUTH,
                           json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": PROMPT}]})

    assert response.status_code == 200, response.text
    assert response.json() == sent


@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG", "STATELESS_CRYPTO"])
def test_every_masking_mode_restores_json_text_and_unknown_keys(httpx_mock, mode):
    def reply(email: str, card: str) -> Dict[str, Any]:
        text = json.dumps({"to": email, "card": card})
        return {"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
                "x_note": f"Email {email} and charge card {card} today"}

    httpx_mock.add_callback(lambda request: httpx.Response(200, json=reply(*stand_ins(request))),
                            method="POST", url=UPSTREAM + "/v1/chat/completions")
    response = client.post("/v1/chat/completions", headers={**AUTH, "X-Shield-Masking-Mode": mode},
                           json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": PROMPT}]})

    assert response.status_code == 200, response.text
    body = response.json()
    assert json.loads(body["choices"][0]["message"]["content"]) == {"to": EMAIL, "card": CARD}
    assert body["x_note"] == PROMPT


def _session_vault(values: Dict[str, str]):
    from llm_shield_proxy.engines.vault import Vault

    vault = Vault(synthetic=True)
    vault.load_state({"original_to_token": {v: t for t, v in values.items()}, "token_to_original": dict(values),
                      "one_way_original_to_token": {}, "type_counters": {"EMAIL": len(values)},
                      "max_token_length": max(map(len, values))})
    return vault


class _CountingBudget:
    def __init__(self) -> None:
        self.calls = 0

    def rehydrate(self, vault: Any, text: str) -> str:
        self.calls += 1
        return vault.rehydrate(text)


def test_a_reply_of_many_strings_is_searched_once_per_stand_in_of_the_reply():
    # A logprobs reply in a long session: thousands of short strings, hundreds of values.
    from llm_shield_proxy.streaming.reply_restore import _stand_ins, restore_reply

    vault = _session_vault({f"filler{i}@example.org": f"real{i}@corp.example" for i in range(500)})
    tokens = [{"token": f"t{i}", "logprob": -0.1, "top_logprobs": [{"token": f"t{j}", "logprob": -1.0} for j in range(20)]}
              for i in range(2000)]
    reply = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "logprobs": {"content": tokens}}]}

    budget = _CountingBudget()
    assert restore_reply(reply, vault, budget) is reply
    assert budget.calls == 0

    reply["choices"][0]["message"]["content"] = "Mail filler7@example.org"
    assert _stand_ins(reply, vault) == ("filler7@example.org",)
    restored = restore_reply(reply, vault, budget)
    assert restored["choices"][0]["message"]["content"] == "Mail real7@corp.example"
    assert restored["choices"][0]["logprobs"] is None  # the tokens of a text that changed
    assert budget.calls == 1


# A session that already holds values, so the reply can carry their stand-ins directly. The
# detector does not take a quote or a backslash into an e-mail address, so only a stored value
# shows that JSON text gets them escaped.
SPECIAL = 'Ann "Q" O\\Brien\nline2\tTab \U0001F600 Zo\u00eb'
SESSION = {"Dana Whitfield": SPECIAL, "Dana Wu": "ask Lee Parkinson", "Lee Parkinson": "lee@corp.example",
           "Kim Hale": "k" * 200}
GEMINI_UPSTREAM = "https://generativelanguage.googleapis.com"
GEMINI = "/v1beta/models/gemini-2.5-flash:generateContent"
GEMINI_KEY = {"x-goog-api-key": "AI" + "za" + "SyEveryFieldTestKey0123456789abcdef"}


@pytest.fixture
def session(monkeypatch):
    async def load(store, session_id, virtual_key_id):
        return _session_vault(SESSION)

    monkeypatch.setattr(main_module.session_vaults, "load_session_vault", load)


def answer(httpx_mock, method: str, url: str, reply: Any) -> None:
    httpx_mock.add_callback(lambda request: httpx.Response(200, json=reply), method=method, url=url)


@pytest.mark.parametrize("path, reply, read", [
    ("/v1/chat/completions",
     {"choices": [{"index": 0, "message": {"role": "assistant", "content": json.dumps({"to": "Dana Whitfield", "n": 1})}}]},
     lambda body: body["choices"][0]["message"]["content"]),
    ("/v1/responses",
     {"id": "resp_1", "object": "response", "output": [
         {"type": "custom_tool_call", "id": "ctc_1", "call_id": "c1", "name": "t", "input": json.dumps({"to": "Dana Whitfield", "n": 1})}]},
     lambda body: body["output"][0]["input"]),
])
def test_json_text_parses_to_a_value_with_a_quote_a_backslash_a_line_break_and_an_emoji(httpx_mock, session, path, reply, read):
    answer(httpx_mock, "POST", UPSTREAM + path, reply)

    response = client.post(path, headers=AUTH, json={"model": "gpt-4o-mini", "input": PROMPT, "messages": [{"role": "user", "content": PROMPT}]})

    assert response.status_code == 200, response.text
    assert json.loads(read(response.json())) == {"to": SPECIAL, "n": 1}


def test_the_non_post_path_escapes_json_text_for_a_stored_value(httpx_mock, session):
    answer(httpx_mock, "PUT", UPSTREAM + "/v1/responses/resp_1", {"id": "resp_1", "output": [
        {"type": "function_call", "id": "fc_1", "call_id": "c1", "name": "f", "arguments": json.dumps({"to": "Dana Whitfield"})}],
        "metadata": {"as_json": json.dumps(["Dana Whitfield"]), "said": "Dana Whitfield"}})

    response = client.put("/v1/responses/resp_1", headers=AUTH, json={"note": PROMPT})

    assert response.status_code == 200, response.text
    body = response.json()
    assert json.loads(body["output"][0]["arguments"]) == {"to": SPECIAL}
    assert json.loads(body["metadata"]["as_json"]) == [SPECIAL]
    assert body["metadata"]["said"] == SPECIAL


def test_a_gemini_reply_gets_grounding_and_citations_back(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI_UPSTREAM)
    monkeypatch.setattr(main_module, "MAX_REHYDRATED_REPLY_BYTES", 4096)
    audio = "UklGR" + "A" * 6000

    def reply(email: str, card: str) -> Dict[str, Any]:
        return {"candidates": [{"index": 0, "finishReason": "STOP", "content": {"role": "model", "parts": [
            {"text": f"Email {email} today"}, {"inlineData": {"mimeType": "audio/wav", "data": audio}}]},
            "groundingMetadata": {"webSearchQueries": [f"who is {email}"],
                                  "groundingChunks": [{"web": {"uri": "https://x.example", "title": f"About {email}"}}],
                                  "groundingSupports": [{"segment": {"text": f"Email {email}"}, "groundingChunkIndices": [0]}]},
            "citationMetadata": {"citations": [{"uri": "https://y.example", "title": f"Card {card}"}]}}]}

    httpx_mock.add_callback(lambda request: httpx.Response(200, json=reply(*stand_ins(request))),
                            method="POST", url=GEMINI_UPSTREAM + GEMINI)
    response = client.post(GEMINI, headers=GEMINI_KEY, json={"contents": [{"role": "user", "parts": [{"text": PROMPT}]}]})

    assert response.status_code == 200, response.text
    candidate = response.json()["candidates"][0]
    assert candidate["content"]["parts"][0]["text"] == f"Email {EMAIL} today"
    assert candidate["content"]["parts"][1]["inlineData"]["data"] == audio
    grounding = candidate["groundingMetadata"]
    assert grounding["webSearchQueries"] == [f"who is {EMAIL}"]
    assert grounding["groundingChunks"][0]["web"]["title"] == f"About {EMAIL}"
    assert grounding["groundingSupports"][0]["segment"]["text"] == f"Email {EMAIL}"
    assert candidate["citationMetadata"]["citations"][0]["title"] == f"Card {CARD}"


def test_an_ollama_reply_gets_a_field_ollama_does_not_document_back(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI_UPSTREAM)

    def reply(email: str, card: str) -> Dict[str, Any]:
        return {"model": "llama3.2", "created_at": "2025-01-01T00:00:00Z", "done": True,
                "message": {"role": "assistant", "content": f"Email {email} today"}, "x_meta": {"note": f"Card {card}"}}

    httpx_mock.add_callback(lambda request: httpx.Response(200, json=reply(*stand_ins(request))),
                            method="POST", url=GEMINI_UPSTREAM + "/api/chat")
    response = client.post("/api/chat", headers=GEMINI_KEY, json={"model": "llama3.2", "stream": False,
                                              "messages": [{"role": "user", "content": PROMPT}]})

    assert response.status_code == 200, response.text
    assert response.json()["message"]["content"] == f"Email {EMAIL} today"
    assert response.json()["x_meta"] == {"note": f"Card {CARD}"}


def test_text_the_native_restore_put_back_is_not_restored_a_second_time(httpx_mock, monkeypatch, session):
    # The value behind "Dana Wu" holds another stand-in, written by the caller: it stays as written.
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI_UPSTREAM)
    answer(httpx_mock, "POST", GEMINI_UPSTREAM + GEMINI, {"candidates": [{"index": 0, "content": {"role": "model", "parts": [
        {"text": "Dana Wu"}]}, "x_note": "Dana Wu"}]})

    response = client.post(GEMINI, headers=GEMINI_KEY, json={"contents": [{"role": "user", "parts": [{"text": PROMPT}]}]})

    assert response.status_code == 200, response.text
    candidate = response.json()["candidates"][0]
    assert candidate["content"]["parts"][0]["text"] == "ask Lee Parkinson"
    assert candidate["x_note"] == "ask Lee Parkinson"


def test_a_gemini_reply_draws_on_one_budget_for_its_text_and_its_other_fields(httpx_mock, monkeypatch, session):
    # The text alone fits the budget, and so does the grounding title; together they do not.
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI_UPSTREAM)
    monkeypatch.setattr(main_module, "MAX_REHYDRATED_REPLY_BYTES", 4096)
    answer(httpx_mock, "POST", GEMINI_UPSTREAM + GEMINI, {"candidates": [{"index": 0, "content": {"role": "model", "parts": [
        {"text": " ".join(["Kim Hale"] * 15)}]},
        "groundingMetadata": {"groundingChunks": [{"web": {"title": " ".join(["Kim Hale"] * 7)}}]}}]})

    response = client.post(GEMINI, headers=GEMINI_KEY, json={"contents": [{"role": "user", "parts": [{"text": PROMPT}]}]})

    assert response.status_code == 502, response.text
    assert "k" * 200 not in response.text


def nested(depth: int, leaf: str) -> str:
    """JSON text of `depth` objects, one inside the other, around `leaf`. Built as text: Python
    3.11's json module cannot encode a value nested 1,000 levels deep."""
    return '{"k": ' * depth + json.dumps(leaf) + "}" * depth


def dig(node: Any, depth: int) -> Any:
    for _ in range(depth):
        node = node["k"]
    return node


def answer_text(httpx_mock, method: str, url: str, body: str) -> None:
    httpx_mock.add_callback(lambda request: httpx.Response(200, content=body.encode(), headers={"content-type": "application/json"}),
                            method=method, url=url)


def fallback_warnings(caplog) -> list:
    return [r for r in caplog.records if r.levelname == "WARNING" and "raw-text fallback" in r.getMessage()]


def assert_no_unhandled_error(caplog) -> None:
    assert not [r for r in caplog.records if r.levelname in ("ERROR", "CRITICAL")], [r.getMessage() for r in caplog.records]


def post_chat() -> httpx.Response:
    return client.post("/v1/chat/completions", headers=AUTH,
                       json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": PROMPT}]})


@pytest.mark.parametrize("depth", [49, 60, 1000])
def test_a_reply_nested_past_the_bound_is_restored_as_raw_text_with_one_warning(httpx_mock, session, caplog, depth):
    # The reply's root holds "deep", so its innermost object sits `depth` levels below the root.
    answer_text(httpx_mock, "POST", UPSTREAM + "/v1/chat/completions",
                '{"choices": [], "deep": ' + nested(depth, "Lee Parkinson") + ', "near": ' + nested(45, "Lee Parkinson") + "}")
    caplog.set_level("WARNING")

    response = post_chat()

    assert response.status_code == 200, response.text
    # Compared as text: Python 3.11's json module cannot read 1,000 levels.
    assert '"deep": ' + nested(depth, "lee@corp.example") + ', "near": ' + nested(45, "lee@corp.example") in response.text
    assert "Lee Parkinson" not in response.text
    warnings = fallback_warnings(caplog)
    assert len(warnings) == 1
    # On Python 3.11 the json module itself stops at about 1,000 levels; the same fallback follows.
    assert "ReplyTooDeep" in warnings[0].getMessage() or (depth == 1000 and "RecursionError" in warnings[0].getMessage())
    assert_no_unhandled_error(caplog)


def test_a_reply_nested_exactly_to_the_bound_is_restored_by_the_walk(httpx_mock, session, caplog):
    # A JSON text leaf shows the walk ran: the raw-text fallback would not escape the quote.
    leaf = json.dumps({"to": "Dana Whitfield"})
    answer_text(httpx_mock, "POST", UPSTREAM + "/v1/chat/completions", '{"choices": [], "deep": ' + nested(48, leaf) + "}")
    caplog.set_level("WARNING")

    response = post_chat()

    assert response.status_code == 200, response.text
    assert json.loads(dig(response.json()["deep"], 48)) == {"to": SPECIAL}
    assert fallback_warnings(caplog) == []
    assert_no_unhandled_error(caplog)


def test_a_reply_nested_past_the_bound_and_past_the_budget_gets_a_502(httpx_mock, session, monkeypatch):
    monkeypatch.setattr(main_module, "MAX_REHYDRATED_REPLY_BYTES", 4096)
    answer_text(httpx_mock, "POST", UPSTREAM + "/v1/chat/completions",
                '{"choices": [], "deep": ' + nested(60, " ".join(["Kim Hale"] * 30)) + "}")

    response = post_chat()

    assert response.status_code == 502, response.text
    assert "k" * 200 not in response.text


def test_a_reply_nested_past_the_bound_is_scanned_before_it_is_restored(httpx_mock, session, monkeypatch, caplog):
    # With response redaction on, the raw text is scanned first: the model's own address is
    # replaced, and the caller's value is still restored.
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    model_email = "bob.model.77@example.net"
    answer_text(httpx_mock, "POST", UPSTREAM + "/v1/chat/completions",
                '{"choices": [], "deep": ' + nested(60, f"Lee Parkinson wrote to {model_email}") + "}")
    caplog.set_level("WARNING")

    response = post_chat()

    assert response.status_code == 200, response.text
    deep = dig(response.json()["deep"], 60)
    assert deep.startswith("lee@corp.example wrote to ")
    assert model_email not in response.text
    assert len(fallback_warnings(caplog)) == 1
    assert_no_unhandled_error(caplog)


def test_a_gemini_reply_nested_past_the_bound_is_restored_as_raw_text(httpx_mock, monkeypatch, session, caplog):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", GEMINI_UPSTREAM)
    answer_text(httpx_mock, "POST", GEMINI_UPSTREAM + GEMINI,
                '{"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": "Lee Parkinson"}]}, "x_deep": '
                + nested(60, "Lee Parkinson") + "}]}")
    caplog.set_level("WARNING")

    response = client.post(GEMINI, headers=GEMINI_KEY, json={"contents": [{"role": "user", "parts": [{"text": PROMPT}]}]})

    assert response.status_code == 200, response.text
    candidate = response.json()["candidates"][0]
    assert candidate["content"]["parts"][0]["text"] == "lee@corp.example"
    assert dig(candidate["x_deep"], 60) == "lee@corp.example"
    assert len(fallback_warnings(caplog)) == 1
    assert_no_unhandled_error(caplog)


@pytest.mark.parametrize("depth, redact", [(60, False), (1000, True)])
def test_a_non_post_reply_nested_past_the_bound_is_restored_as_text(httpx_mock, monkeypatch, session, caplog, depth, redact):
    # The redaction walk has no bound of its own: it does not run.
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)
    answer_text(httpx_mock, "PUT", UPSTREAM + "/v1/responses/resp_1", '{"id": "resp_1", "deep": ' + nested(depth, "Lee Parkinson") + "}")
    caplog.set_level("WARNING")

    response = client.put("/v1/responses/resp_1", headers=AUTH, json={"note": PROMPT})

    assert response.status_code == 200, response.text
    assert '"deep": ' + nested(depth, "lee@corp.example") in response.text
    # On Python 3.11 the json module cannot read 1,000 levels: the reply is text from the start, with no warning.
    assert len(fallback_warnings(caplog)) == 1 or (depth == 1000 and sys.version_info < (3, 12))
    assert_no_unhandled_error(caplog)


def test_a_chat_request_sent_to_anthropic_as_messages_gets_its_values_back(httpx_mock, monkeypatch):
    # The OpenAI request goes up in the Messages format; the restored reply is turned back.
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com")

    def reply(email: str, card: str) -> Dict[str, Any]:
        return {"id": "msg_3", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5", "stop_reason": "end_turn",
                "content": [{"type": "thinking", "thinking": f"Mail {email}", "signature": "Eq" + "sig=="},
                            {"type": "text", "text": f"Email {email} and charge card {card} today"}],
                "usage": {"input_tokens": 5, "output_tokens": 9}}

    httpx_mock.add_callback(lambda request: httpx.Response(200, json=reply(*stand_ins(request))),
                            method="POST", url="https://api.anthropic.com/v1/messages")
    response = client.post("/v1/chat/completions", headers=AUTH,
                           json={"model": "claude-sonnet-4-5", "messages": [{"role": "user", "content": PROMPT}]})

    assert response.status_code == 200, response.text
    assert response.json()["choices"][0]["message"]["content"] == PROMPT


# The words beside a sound or a picture: the transcript of a spoken chat reply, and the prompt of a
# generated picture as the model wrote it again.

OWN = "robin.model@example.net"  # the model's own: replaced only with response redaction on
CHAT_PATH, RESPONSES_PATH = "/v1/chat/completions", "/v1/responses"


def _said(email: str, card: str) -> str:
    return f"I wrote to {email} and charged {card}. Ask {OWN} for more."


def _events(httpx_mock, path: str, body: Dict[str, Any], reply: Callable[[str], list]) -> list:
    """The events the client gets for the events `reply` makes of the model's text."""

    def answer(request: httpx.Request) -> httpx.Response:
        stream = "".join(f"data: {json.dumps(event)}\n\n" for event in reply(_said(*stand_ins(request))))
        return httpx.Response(200, content=stream.encode(), headers={"content-type": "text/event-stream"})

    httpx_mock.add_callback(answer, method="POST", url=UPSTREAM + path)
    response = client.post(path, headers=AUTH, json={"model": "m", "stream": True, **body})
    assert response.status_code == 200, response.text
    return [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: {")]


def _check_said(text: str, redact: bool) -> None:
    start, end = _said(EMAIL, CARD).split(OWN)
    assert text.startswith(start) and text.endswith(end), text
    assert (OWN in text) is not redact


redaction = pytest.mark.parametrize("redact", [False, True], ids=["restore", "restore and redact"])


def _chunk(delta: Dict[str, Any], finish: Any = None, index: int = 0) -> Dict[str, Any]:
    choice = {"index": index, "delta": delta, "finish_reason": finish}
    return {"id": "c", "object": "chat.completion.chunk", "model": "m", "choices": [choice]}


@redaction
@pytest.mark.parametrize("size", [1, 7, 1000])
@pytest.mark.parametrize("end", ["finish", "finish with audio", "no finish"])
def test_the_transcript_of_a_streamed_spoken_reply(httpx_mock, monkeypatch, redact, size, end):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)

    def reply(text: str) -> list:
        pieces = [text[i : i + size] for i in range(0, len(text), size)]
        chunks = [_chunk({"role": "assistant", "audio": {"id": "audio_1"}})]
        for piece in pieces:  # two answers, each with its own words, and the sound between the words
            chunks += [_chunk({"audio": {"transcript": piece}}, index=index) for index in (0, 1)]
            chunks.append(_chunk({"audio": {"data": "AAAA"}}))
        last = {"finish": {}, "finish with audio": {"audio": {"expires_at": 1}}}
        return chunks + ([_chunk(last[end], "stop", index) for index in (0, 1)] if end in last else [])

    events = _events(httpx_mock, CHAT_PATH, {"messages": [{"role": "user", "content": PROMPT}]}, reply)
    spoken, sound = {0: "", 1: ""}, ""
    for choice in (choice for event in events for choice in event["choices"]):
        audio = choice["delta"].get("audio") or {}
        spoken[choice["index"]] += audio.get("transcript", "")
        sound += audio.get("data", "")
        assert set(choice["delta"]) <= {"role", "audio"}
    for text in spoken.values():
        _check_said(text, redact)
    assert sound and set(sound) == {"A"}


@redaction
@pytest.mark.parametrize("streamed", [False, True], ids=["whole", "streamed"])
def test_the_prompt_of_a_picture_in_a_responses_reply(httpx_mock, monkeypatch, redact, streamed):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)

    def response(text: str) -> Dict[str, Any]:
        item = {"type": "image_generation_call", "id": "ig_1", "status": "completed", "revised_prompt": text, "result": "AAAA"}
        return {"id": "resp_1", "object": "response", "status": "completed", "output": [item]}

    def reply(text: str) -> list:
        whole = response(text)
        done = {"type": "response.output_item.done", "output_index": 0, "item": whole["output"][0]}
        return [done, {"type": "response.completed", "response": whole}]

    if streamed:
        done, last = _events(httpx_mock, RESPONSES_PATH, {"input": PROMPT}, reply)
        items = [done["item"], *last["response"]["output"]]
    else:
        got = exchange(RESPONSES_PATH, {"model": "m", "input": PROMPT}, lambda *found: response(_said(*found)), httpx_mock)
        items = got.json()["output"]
    for item in items:
        _check_said(item["revised_prompt"], redact)
        assert item["result"] == "AAAA"


@redaction
def test_the_transcript_of_a_whole_spoken_reply(httpx_mock, monkeypatch, redact):
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", redact)

    def reply(*found: str) -> Dict[str, Any]:
        message = {"role": "assistant", "content": None, "audio": {"id": "audio_1", "data": "AAAA", "transcript": _said(*found)}}
        return {"id": "c", "object": "chat.completion", "choices": [{"index": 0, "message": message, "finish_reason": "stop"}]}

    got = exchange(CHAT_PATH, {"model": "m", "messages": [{"role": "user", "content": PROMPT}]}, reply, httpx_mock)
    _check_said(got.json()["choices"][0]["message"]["audio"]["transcript"], redact)
