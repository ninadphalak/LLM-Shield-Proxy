"""SYSTEM_PROMPT_VALUES: what the reply holds when the model repeats a value of the system prompt.

`one_way`, the default: the stand-in the provider got. `restore`: the value, like one of a user
message, in every request format, whole and streamed. The provider gets a stand-in either way.
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Callable, Dict, List, NamedTuple

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from pytest_httpx import IteratorStream

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import Settings, settings
from tests.test_policy_file_at_start_up import KEY_ONE, _refusal, policies  # noqa: F401
from tests.test_redaction_choices_on_replies import roles  # noqa: F401

client = TestClient(app)

UPSTREAM = "https://upstream.example"
SUPPORT = "help.desk" + "@acme-corp.com"
PHONE = "415-555-" + "2671"
CALLER = "jane.doe" + "@gmail.com"
PROMPT = f"Tell customers to write to {SUPPORT} or call {PHONE} today."
QUESTION = f"I am {CALLER}, how do I reach you?"
AUTH = {"Authorization": "Bearer " + "sk-" + "proj-" + "system-prompt-test-key"}


class Format(NamedTuple):
    path: str
    body: Dict[str, Any]  # a request with PROMPT where the application's text goes, and QUESTION
    prompt: Callable[[dict], str]  # the system prompt of the body the provider got
    question: Callable[[dict], str]
    reply: Callable[[str], dict]
    text: Callable[[dict], str]
    pieces: Callable[[str], List[dict]]  # the events of a stream that says one piece each
    piece: Callable[[dict], str]
    stream_path: str = ""


def _delta(event: dict) -> str:
    return "".join((choice.get("delta") or {}).get("content") or "" for choice in event.get("choices") or [])


def _chat(messages: List[dict], path: str = "/v1/chat/completions") -> Format:
    return Format(
        path, {"model": "m", "messages": messages},
        lambda sent: sent["messages"][0]["content"], lambda sent: sent["messages"][1]["content"],
        lambda text: {"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]},
        lambda reply: reply["choices"][0]["message"]["content"],
        lambda piece: [{"choices": [{"index": 0, "delta": {"content": piece}}]}], _delta,
    )


def _anthropic(system: Any, prompt: Callable[[dict], str]) -> Format:
    return Format(
        "/v1/messages",
        {"model": "claude-x", "max_tokens": 9, "system": system, "messages": [{"role": "user", "content": QUESTION}]},
        prompt, lambda sent: sent["messages"][0]["content"],
        lambda text: {"id": "m", "type": "message", "role": "assistant", "content": [{"type": "text", "text": text}]},
        lambda reply: reply["content"][0]["text"],
        lambda piece: [{"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": piece}}],
        lambda event: (event.get("delta") or {}).get("text") or "",
    )


def _responses(body: dict, prompt: Callable[[dict], str], question: Callable[[dict], str]) -> Format:
    return Format(
        "/v1/responses", {"model": "gpt-x", **body}, prompt, question,
        lambda text: {"id": "r", "output": [{"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": text}]}]},
        lambda reply: reply["output"][0]["content"][0]["text"],
        lambda piece: [{"type": "response.output_text.delta", "item_id": "i", "output_index": 0, "content_index": 0, "delta": piece}],
        lambda event: event["delta"] if event.get("type") == "response.output_text.delta" else "",
    )


def _gemini_text(reply: dict) -> str:
    return "".join(p.get("text", "") for c in reply.get("candidates") or [] for p in (c.get("content") or {}).get("parts") or [])


def _gemini(field: str) -> Format:
    def reply(text: str) -> dict:
        return {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": text}]}}]}

    return Format(
        "/v1beta/models/gemini-2.5-flash:generateContent",
        {field: {"parts": [{"text": PROMPT}]}, "contents": [{"role": "user", "parts": [{"text": QUESTION}]}]},
        lambda sent: sent[field]["parts"][0]["text"], lambda sent: sent["contents"][0]["parts"][0]["text"],
        reply, _gemini_text, lambda piece: [reply(piece)], _gemini_text,
        "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
    )


ANSWER_NEXT = {"role": "user", "content": QUESTION}
FORMATS: Dict[str, Format] = {
    "chat system": _chat([{"role": "system", "content": PROMPT}, ANSWER_NEXT]),
    "chat developer": _chat([{"role": "developer", "content": PROMPT}, ANSWER_NEXT]),
    "anthropic": _anthropic(PROMPT, lambda sent: sent["system"]),
    "anthropic blocks": _anthropic([{"type": "text", "text": PROMPT}], lambda sent: sent["system"][0]["text"]),
    "responses instructions": _responses(
        {"instructions": PROMPT, "input": QUESTION}, lambda sent: sent["instructions"], lambda sent: sent["input"]),
    "responses developer item": _responses(
        {"input": [{"role": "developer", "content": PROMPT}, ANSWER_NEXT]},
        lambda sent: sent["input"][0]["content"], lambda sent: sent["input"][1]["content"]),
    "gemini": _gemini("systemInstruction"),
    "gemini snake case": _gemini("system_instruction"),
    "cohere": Format(
        "/v1/chat", {"model": "command-r", "preamble": PROMPT, "message": QUESTION},
        lambda sent: sent["preamble"], lambda sent: sent["message"],
        lambda text: {"text": text}, lambda reply: reply["text"],
        lambda piece: [{"event_type": "text-generation", "text": piece}], lambda event: event.get("text", ""),
    ),
}


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", UPSTREAM)
    monkeypatch.setattr(settings, "SYSTEM_PROMPT_VALUES", "one_way")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_CANARY_TRIPWIRE", False)


class Exchange(NamedTuple):
    prompt: str  # the system prompt the provider got
    question: str
    text: str  # what the client got


def ask(httpx_mock, form: Format, stream: bool = False, headers: Any = AUTH, say: Any = None, body: Any = None) -> Exchange:
    """One request. The model answers with the system prompt and the question as it got them, or
    with `say(prompt, question)`."""
    sent: List[Exchange] = []

    def provider(request: httpx.Request) -> httpx.Response:
        received = json.loads(request.content)
        prompt, question = form.prompt(received), form.question(received)
        sent.append(Exchange(prompt, question, ""))
        text = say(prompt, question) if say else f"{prompt} | {question}"
        if not stream:
            return httpx.Response(200, json=form.reply(text))
        events = [event for i in range(0, len(text), 5) for event in form.pieces(text[i : i + 5])]
        named = (f"event: {e['type']}\n" if "type" in e else "" for e in events)
        parts = [f"{name}data: {json.dumps(event)}\n\n".encode() for name, event in zip(named, events)]
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=IteratorStream(parts))

    httpx_mock.reset()
    httpx_mock.add_callback(provider)
    path = form.stream_path if stream and form.stream_path else form.path
    asked = {**(body or form.body), **({"stream": True} if stream and not form.stream_path else {})}
    response = client.post(path, headers=headers, json=asked)
    assert response.status_code == 200, response.text
    if stream:
        text = "".join(form.piece(json.loads(line[6:])) for line in response.text.splitlines() if line.startswith("data: {"))
    else:
        text = form.text(response.json())
    return sent[0]._replace(text=text)


WHOLE_AND_STREAMED = pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])


@WHOLE_AND_STREAMED
@pytest.mark.parametrize("name", list(FORMATS))
def test_the_reply_holds_the_value_with_restore_and_the_stand_in_without(name, stream, httpx_mock, monkeypatch):
    form = FORMATS[name]

    default = ask(httpx_mock, form, stream)
    monkeypatch.setattr(settings, "SYSTEM_PROMPT_VALUES", "restore")
    restored = ask(httpx_mock, form, stream)

    for seen in (default, restored):  # the provider gets a stand-in either way
        assert not any(value in seen.prompt + seen.question for value in (SUPPORT, PHONE, CALLER)), seen
    if name == "cohere" and stream:  # Cohere's own stream: a value of the user is not restored there either
        assert restored.text == f"{restored.prompt} | {restored.question}"
        return
    assert default.text == f"{default.prompt} | {QUESTION}"
    assert restored.text == f"{PROMPT} | {QUESTION}"


@pytest.mark.parametrize("path, fields", [
    ("/model/m/converse", {"system": [{"text": PROMPT}]}),
    ("/api/generate", {"system": PROMPT}),
    ("/v1/chat/completions", {"extra_body": {"system": PROMPT}}),
    ("/v1/chat/completions", {"extra_body": {"messages": [{"role": "system", "content": PROMPT}]}}),
])
def test_the_other_places_of_a_system_prompt_follow_the_setting_too(path, fields, httpx_mock, monkeypatch):
    httpx_mock.add_callback(lambda request: httpx.Response(200, json={"said": json.loads(request.content)}), is_reusable=True)
    seen = {}
    for value in ("one_way", "restore"):
        monkeypatch.setattr(settings, "SYSTEM_PROMPT_VALUES", value)
        answer = client.post(path, headers=AUTH, json={"model": "m", "stream": False, "prompt": QUESTION, **fields})
        seen[value] = answer.json()["said"]
        assert SUPPORT not in httpx_mock.get_requests()[-1].content.decode()

    assert seen["restore"] == {"model": "m", "stream": False, "prompt": QUESTION, **fields}
    assert seen["one_way"]["prompt"] == QUESTION and SUPPORT not in json.dumps(seen["one_way"])


@WHOLE_AND_STREAMED
def test_an_allowed_contact_detail_of_the_prompt_reaches_the_reader_as_written(stream, httpx_mock, monkeypatch):
    """The other answer the quick start gives."""
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", f"{SUPPORT},{PHONE}")

    seen = ask(httpx_mock, FORMATS["chat system"], stream)

    assert seen.prompt == PROMPT and CALLER not in seen.question
    assert seen.text == f"{PROMPT} | {QUESTION}"


@WHOLE_AND_STREAMED
@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG", "STATELESS_CRYPTO", "SCRUB", "HMAC"])
def test_a_masking_mode_that_restores_nothing_still_restores_nothing(mode, stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "w" * 40)
    monkeypatch.setattr(settings, "SYSTEM_PROMPT_VALUES", "restore")

    seen = ask(httpx_mock, FORMATS["anthropic"], stream, headers={**AUTH, "X-Shield-Masking-Mode": mode})

    assert SUPPORT not in seen.prompt and PHONE not in seen.prompt
    restores = mode not in ("SCRUB", "HMAC")
    assert seen.text == (f"{PROMPT} | {QUESTION}" if restores else f"{seen.prompt} | {seen.question}")


@WHOLE_AND_STREAMED
def test_two_roles_in_one_process_each_follow_their_own_value(stream, roles, httpx_mock, monkeypatch):  # noqa: F811
    heads = roles({"desk": {"SYSTEM_PROMPT_VALUES": "restore"}, "docs": {"SYSTEM_PROMPT_VALUES": "one_way"}, "plain": {}})
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_AGENT_BREAKER", False)  # it stops a turn sent again
    session = {"X-Session-ID": f"s-{uuid.uuid4().hex}"}  # the same id: a session belongs to one key

    for everyone in ("one_way", "restore"):
        monkeypatch.setattr(settings, "SYSTEM_PROMPT_VALUES", everyone)
        for _turn in range(2):
            for name, restores in (("desk", True), ("docs", False), ("plain", everyone == "restore")):
                seen = ask(httpx_mock, FORMATS["chat system"], stream, headers={**heads[name], **session})
                assert seen.text == f"{PROMPT if restores else seen.prompt} | {QUESTION}", (name, everyone)


@WHOLE_AND_STREAMED
@pytest.mark.parametrize("value", ["one_way", "restore"])
def test_a_session_keeps_one_stand_in_and_restores_it_on_a_later_turn(value, stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SYSTEM_PROMPT_VALUES", value)
    headers = {**AUTH, "X-Session-ID": f"s-{uuid.uuid4().hex}"}
    form = FORMATS["anthropic"]

    first = ask(httpx_mock, form, stream, headers=headers)
    later = ask(httpx_mock, form, stream, headers=headers)
    # The caller sends the address too: the same stand-in with `restore`, one of its own without.
    typed = {**form.body, "messages": [{"role": "user", "content": f"Is it {SUPPORT}?"}]}
    asked = ask(httpx_mock, form, stream, headers=headers, body=typed)
    # A turn with no system prompt whose reply still quotes the stand-in of the first.
    bare = {**form.body, "system": "Be brief."}
    quoted = ask(httpx_mock, form, stream, headers=headers, body=bare, say=lambda _p, _q: first.prompt)

    assert first.prompt == later.prompt == asked.prompt
    if value == "restore":
        assert first.text == later.text == f"{PROMPT} | {QUESTION}"
        assert asked.text == f"{PROMPT} | Is it {SUPPORT}?" and asked.question[6:-1] in first.prompt
        assert quoted.text == PROMPT
    else:
        assert first.text == later.text == f"{first.prompt} | {QUESTION}"
        assert asked.text == f"{first.prompt} | Is it {SUPPORT}?" and asked.question[6:-1] not in first.prompt
        assert quoted.text == first.prompt


@WHOLE_AND_STREAMED
def test_an_image_address_with_a_restored_value_is_still_blocked(stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SYSTEM_PROMPT_VALUES", "restore")

    def picture(prompt: str, _question: str) -> str:
        return f"See ![logo](https://pictures.example/{prompt.split(' or call')[0].rsplit(' ', 1)[1]}) here. {prompt}"

    seen = ask(httpx_mock, FORMATS["chat system"], stream, say=picture)

    assert seen.text == f"See ![logo]([IMAGE_EXFILTRATION_BLOCKED]) here. {PROMPT}"


@WHOLE_AND_STREAMED
def test_the_reply_scan_still_replaces_what_the_model_adds(stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SYSTEM_PROMPT_VALUES", "restore")
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", True)
    added = "someone.else" + "@other-corp.com"

    seen = ask(httpx_mock, FORMATS["chat system"], stream, say=lambda prompt, _q: f"{prompt} Or write to {added} now.")

    assert seen.text.startswith(PROMPT) and added not in seen.text


def test_tool_descriptions_and_end_user_ids_stay_one_way(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "SYSTEM_PROMPT_VALUES", "restore")
    form = FORMATS["chat system"]
    tool = {"type": "function", "function": {"name": "mail", "description": f"Ask {CALLER} first."}}
    body = {**form.body, "user": SUPPORT, "tools": [tool], "messages": [{"role": "system", "content": "Hi."}, {"role": "user", "content": "Hi."}]}

    def provider(request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)
        return httpx.Response(200, json=form.reply(f"{sent['user']} {sent['tools'][0]['function']['description']}"))

    httpx_mock.add_callback(provider)
    reply = client.post(form.path, headers=AUTH, json=body).text

    assert SUPPORT not in reply and CALLER not in reply


@pytest.mark.parametrize(
    "line, reason",
    [
        ("SYSTEM_PROMPT_VALUE: restore", "(did you mean SYSTEM_PROMPT_VALUES?)"),
        ("system_prompt_values: restore", "(did you mean SYSTEM_PROMPT_VALUES?)"),
        ("SYSTEM_PROMPT_VALUES: Restore", "SYSTEM_PROMPT_VALUES must be exactly one of: one_way, restore"),
        ("SYSTEM_PROMPT_VALUES: true", "SYSTEM_PROMPT_VALUES must be exactly one of: one_way, restore"),
    ],
)
def test_a_wrong_name_or_word_in_a_role_stops_the_start(line, reason, policies):  # noqa: F811
    policies.write_text(f"roles:\n  desk:\n    {line}\nvirtual_keys:\n  {KEY_ONE}: desk\n", encoding="utf-8")
    assert reason in _refusal()


def test_the_shipped_default_is_one_way(monkeypatch):
    monkeypatch.delenv("SYSTEM_PROMPT_VALUES", raising=False)
    assert Settings(_env_file=None).SYSTEM_PROMPT_VALUES == "one_way"


@WHOLE_AND_STREAMED
def test_each_listed_spelling_of_a_phone_number_is_kept_and_another_is_not(stream, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "REDACTION_ALLOW_VALUES", f"{PHONE},(415) 555-2671")
    form = FORMATS["anthropic"]

    for spelling, kept in ((PHONE, True), ("(415) 555-2671", True), ("415.555.2671", False)):
        seen = ask(httpx_mock, form, stream, body={**form.body, "system": f"Call {spelling} today."})
        assert (spelling in seen.prompt, spelling in seen.text) == (kept, kept), spelling


def test_a_wrong_word_in_the_environment_is_refused(monkeypatch):
    monkeypatch.setenv("SYSTEM_PROMPT_VALUES", "true")
    with pytest.raises(ValidationError, match="SYSTEM_PROMPT_VALUES"):
        Settings(_env_file=None)
