"""api/stored_replies.py: a reply that a client fetches after the request that made it, such as a background
answer. Who gets its values back, and what anyone else sees. In memory and in Redis, through the app
with a stand-in provider."""

from __future__ import annotations

import json
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api import main as proxy_main
from llm_shield_proxy.api import previous_turns, stored_replies
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import crypto_vault
from tests.test_a_follow_up_turn_finds_its_values import store  # noqa: F401  # a fixture

ADA, PHONE = "ada.berg@acme-corp.com", "415-555-0123"
ASK = f"Mail {ADA}, call {PHONE}"
KEY, OTHER_KEY = "client-key-one", "client-key-two"
HEADER = "x-shield-previous-response"
MASKED = "Mail [EMAIL_REDACTED], call [PHONE_REDACTED]"
pytestmark = pytest.mark.usefixtures("store")


def _response(number: int, text: str, status: str = "completed") -> dict:
    output = [{"type": "message", "id": f"msg_{number}", "role": "assistant", "content": [{"type": "output_text", "text": text}]}]
    return {"id": f"resp_{number}", "object": "response", "status": status, "background": True, "output": output if text else []}


def _events(number: int, text: str) -> list[dict]:
    """Two characters an event, so each value is cut many times."""
    place = {"item_id": f"msg_{number}", "output_index": 0, "content_index": 0}
    events = [
        {"type": "response.created", "response": _response(number, "", "queued")},
        *({"type": "response.output_text.delta", **place, "delta": text[i : i + 2]} for i in range(0, len(text), 2)),
        {"type": "response.output_text.done", **place, "text": text},
        {"type": "response.completed", "response": _response(number, text)},
    ]
    return [{**event, "sequence_number": i} for i, event in enumerate(events)]


def _sse(events: list[dict]) -> httpx.Response:
    text = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
    return httpx.Response(200, text=text, headers={"content-type": "text/event-stream"})


class Provider:
    def __init__(self) -> None:
        self.said: dict[str, str] = {}
        self.targets: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        self.targets.append(f"{request.method} {url.path}{'?' + url.query.decode() if url.query else ''}")
        words = url.path.strip("/").split("/")
        if request.method == "POST" and words[-1] == "cancel":
            number = int(words[-2].split("_")[1])
            return httpx.Response(200, json=_response(number, self.said[words[-2]][:-4], "cancelled"))
        if request.method == "POST":
            return self.made(words[-1], json.loads(request.content))
        kept = next((word for word in words if word in self.said), None)
        if kept is None:
            return httpx.Response(404, json={"error": {"message": f"Nothing found with id {words[-1]}."}})
        number, text = int(kept.split("_")[1]), self.said[kept]
        if words[-1] in ("input_items", "messages"):
            return httpx.Response(200, json={"object": "list", "data": [{"role": "user", "content": text}]})
        if "completions" in words:
            return httpx.Response(200, json=self.chat(number, text))
        if url.params.get("stream") == "true":
            after = int(url.params.get("starting_after", -1))
            return _sse([event for event in _events(number, text) if event["sequence_number"] > after])
        return httpx.Response(200, json=_response(number, text))

    def chat(self, number: int, text: str) -> dict:
        return {"id": f"chatcmpl_{number}", "object": "chat.completion", "choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]}

    def made(self, route: str, body: dict) -> httpx.Response:
        number = len(self.said) + 1
        if route == "completions":
            text = body["messages"][-1]["content"]
            self.said[f"chatcmpl_{number}"] = text
            if not body.get("stream"):
                return httpx.Response(200, json=self.chat(number, text))
            chunk = {"id": f"chatcmpl_{number}", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": text}}]}
            return httpx.Response(200, text=f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n", headers={"content-type": "text/event-stream"})
        self.said[f"resp_{number}"] = body["input"]
        if body.get("stream"):
            return _sse(_events(number, body["input"]))
        return httpx.Response(200, json=_response(number, "", "queued"))


@pytest.fixture
def provider(monkeypatch, httpx_mock):
    for name, value in {
        "valid_virtual_keys_set": {KEY, OTHER_KEY}, "UPSTREAM_API_KEY": "unused", "UPSTREAM_BASE_URL": "https://api.openai.com",
        "ENABLE_SYNTHETIC_SWAPPING": True,
    }.items():  # fmt: skip
        monkeypatch.setattr(settings, name, value)
    made = Provider()
    httpx_mock.add_callback(made, is_reusable=True, is_optional=True)
    return made


@pytest.fixture
def client(provider):
    with TestClient(proxy_main.app) as opened:
        opened.headers["Authorization"] = f"Bearer {KEY}"
        yield opened


def _start(client, text=ASK, headers=None, **options) -> str:
    made = client.post("/v1/responses", json={"model": "m", "input": text, "background": True, **options}, headers=headers)
    assert made.status_code == 200, made.text
    return re.search(r"resp_\d+", made.text)[0]


def _text(reply) -> str:
    assert reply.status_code == 200, reply.text
    return reply.json()["output"][0]["content"][0]["text"]


def _streamed(reply) -> tuple[str, str, list]:
    """(the deltas, the finished text, the numbers of the events)."""
    assert reply.status_code == 200, reply.text
    events = [json.loads(line[6:]) for line in reply.text.splitlines() if line.startswith("data: {")]
    deltas = "".join(e["delta"] for e in events if e["type"] == "response.output_text.delta")
    return deltas, events[-1]["response"]["output"][0]["content"][0]["text"], [e.get("sequence_number") for e in events]


@pytest.mark.parametrize("mode", ["SYNTHETIC", "STRUCTURAL_TAG"])
def test_a_background_answer_shows_the_values_of_its_request(client, provider, mode):
    way = {"X-Shield-Masking-Mode": mode}
    reply_id = _start(client, headers=way)
    assert ADA not in provider.said[reply_id] and PHONE not in provider.said[reply_id]
    for _ in range(2):  # a client polls
        got = client.get(f"/v1/responses/{reply_id}", headers=way)
        assert _text(got) == ASK and HEADER not in got.headers
    items = client.get(f"/v1/responses/{reply_id}/input_items?limit=5", headers=way)
    assert items.json()["data"][0]["content"] == ASK
    assert provider.targets[-1] == f"GET /v1/responses/{reply_id}/input_items?limit=5"


def test_it_shows_those_of_the_turns_before_it_too(client):
    first = _start(client)
    second = _start(client, "And bob.lopez@acme-corp.com", previous_response_id=first)
    assert _text(client.get(f"/v1/responses/{first}")) == ASK
    assert _text(client.get(f"/v1/responses/{second}")) == "And bob.lopez@acme-corp.com"


@pytest.mark.parametrize("body", [{}, {"json": {}}])
def test_a_cancelled_answer_shows_what_it_had(client, provider, body):
    reply_id = _start(client)
    got = client.post(f"/v1/responses/{reply_id}/cancel", **body)
    assert got.json()["status"] == "cancelled" and ADA in _text(got)
    assert provider.targets[-1] == f"POST /v1/responses/{reply_id}/cancel"


@pytest.mark.parametrize("path", ["/v1/responses/{}", "/v1/responses/{}?stream=true", "/v1/responses/{}/input_items"])
def test_another_key_sees_neither_the_values_nor_a_made_up_one(client, provider, path):
    reply_id = _start(client)
    got = client.get(path.format(reply_id), headers={"Authorization": f"Bearer {OTHER_KEY}"})
    assert got.status_code == 200 and got.headers[HEADER] == "unknown"
    assert "ada.berg" not in got.text and "555-0123" not in got.text
    made_up = re.findall(r"[\w.]+@[\w.]+\w|\d{3}-\d{3}-\d{4}", provider.said[reply_id])
    assert len(made_up) == 2 and not [value for value in made_up if value in got.text]
    assert "[EMAIL_REDACTED]" in got.text and "[PHONE_REDACTED]" in got.text
    # And the caller who asked still gets them.
    assert _text(client.get(f"/v1/responses/{reply_id}")) == ASK


def test_another_role_of_the_same_key_sees_them_neither(client, monkeypatch):
    reply_id = _start(client)
    real = previous_turns.Turn.__init__

    def of_the_role_support(self, session_store, key_id, role, *rest):
        real(self, session_store, key_id, "support", *rest)

    monkeypatch.setattr(previous_turns.Turn, "__init__", of_the_role_support)
    got = client.get(f"/v1/responses/{reply_id}")
    assert _text(got) == MASKED and got.headers[HEADER] == "unknown"


def test_a_caller_without_a_key_sees_markers(client, monkeypatch):
    monkeypatch.setattr(settings, "OVERRIDE_CLIENT_AUTH", True)
    del client.headers["Authorization"]
    got = client.get(f"/v1/responses/{_start(client)}")
    assert _text(got) == MASKED and got.headers[HEADER] == "unknown"


def _restart(monkeypatch, store) -> None:  # noqa: F811
    """This process forgets what it knew, as after a restart or in another replica."""
    monkeypatch.setattr(previous_turns, "memory_store", previous_turns.ReplyCopies())


def test_after_a_restart_only_redis_still_knows_them(client, store, monkeypatch):  # noqa: F811
    reply_id = _start(client)
    _restart(monkeypatch, store)
    got = client.get(f"/v1/responses/{reply_id}")
    assert (_text(got), got.headers.get(HEADER)) == ((ASK, None) if store.fake else (MASKED, "unknown"))


def _forget(store) -> None:  # noqa: F811
    """The time of the copies is up. The markers of them stay."""
    if store.fake:
        for name in [name for name in store.fake.keys() if name.startswith("vault:reply:")]:
            del store.fake.strings[name]
    else:
        for place in list(previous_turns.memory_store._copies):
            previous_turns.memory_store._drop(place)


def test_expired_values_give_markers_and_never_a_refusal(client, provider, store, monkeypatch):  # noqa: F811
    reply_id = _start(client)
    _forget(store)
    got = client.get(f"/v1/responses/{reply_id}")
    assert _text(got) == MASKED and got.headers[HEADER] == "unknown"
    stopped = client.post(f"/v1/responses/{reply_id}/cancel")
    assert stopped.json()["status"] == "cancelled" and stopped.headers[HEADER] == "unknown"
    monkeypatch.setattr(settings, "EXPIRED_TURN_POLICY", "answer")
    got = client.get(f"/v1/responses/{reply_id}")
    assert _text(got) == provider.said[reply_id] and got.headers[HEADER] == "unknown"


def test_a_tag_is_a_sign_by_itself(client, provider, store):  # noqa: F811
    way = {"X-Shield-Masking-Mode": "STRUCTURAL_TAG"}
    reply_id = _start(client, headers=way)
    _forget(store)
    got = client.get(f"/v1/responses/{reply_id}", headers=way)
    assert _text(got) == provider.said[reply_id] == "Mail [EMAIL_1], call [PHONE_1]" and got.headers[HEADER] == "unknown"


def test_nothing_is_kept_or_used_when_it_is_turned_off(client, monkeypatch):
    reply_id = _start(client)
    monkeypatch.setattr(settings, "KEEP_VALUES_FOR_NEXT_TURN", False)
    got = client.get(f"/v1/responses/{reply_id}")
    assert _text(got) == MASKED and got.headers[HEADER] == "unknown"


def test_a_session_uses_its_own_values(client, store):  # noqa: F811
    session = {"X-Session-ID": "a-session"}
    reply_id = _start(client, headers=session)
    got = client.get(f"/v1/responses/{reply_id}", headers=session)
    assert _text(got) == ASK and HEADER not in got.headers
    for other in ({}, {"X-Session-ID": "another"}):
        got = client.get(f"/v1/responses/{reply_id}", headers=other)
        assert _text(got) == MASKED and got.headers[HEADER] == "unknown"


def test_a_reply_made_without_a_session_is_found_from_one(client):
    reply_id = _start(client)
    session = {"X-Session-ID": "a-session"}
    _start(client, "Mail bob.lopez@acme-corp.com", headers=session)
    got = client.get(f"/v1/responses/{reply_id}", headers=session)
    assert _text(got) == ASK and HEADER not in got.headers
    # Its values are not added to the session.
    got = client.post("/v1/guard/rehydrate", json={"text": "x", "session_id": "a-session"})
    assert ADA not in got.text


@pytest.mark.parametrize("mode", ["HMAC", "SCRUB"])
def test_a_one_way_mode_is_left_alone(client, provider, mode, monkeypatch):
    monkeypatch.setattr(settings, "SHIELD_WATERMARK_SECRET", "a-made-up-secret-for-this-test")
    way = {"X-Shield-Masking-Mode": mode}
    reply_id = _start(client, headers=way)
    for query in ("", "?stream=true"):
        got = client.get(f"/v1/responses/{reply_id}{query}", headers=way)
        assert provider.said[reply_id] in got.text and HEADER not in got.headers


@pytest.mark.parametrize("session", [{}, {"X-Session-ID": "a-session"}])
def test_encrypted_tokens_are_read_by_the_same_key_only(client, session, monkeypatch):
    monkeypatch.setattr(crypto_vault, "get_crypto_dek", lambda: b"k" * 32)
    way = {"X-Shield-Masking-Mode": "STATELESS_CRYPTO", **session}
    reply_id = _start(client, headers=way, stream=True)
    assert _text(client.get(f"/v1/responses/{reply_id}", headers=way)) == ASK
    for last in (1, 20, 41):
        rest = client.get(f"/v1/responses/{reply_id}?stream=true&starting_after={last}", headers=way)
        assert _streamed(rest)[1] == ASK
    other = client.get(f"/v1/responses/{reply_id}", headers={**way, "Authorization": f"Bearer {OTHER_KEY}"})
    assert ADA not in other.text and PHONE not in other.text


def test_an_answer_without_a_personal_value_stays_as_it_is(client, provider):
    reply_id = _start(client, "Where is the help desk?")
    provider.said[reply_id] = "Call 030 22334455 or mail help@city.example-office.de"
    got = client.get(f"/v1/responses/{reply_id}")
    assert _text(got) == provider.said[reply_id] and HEADER not in got.headers


def test_a_streamed_answer_is_restored_as_it_comes(client, provider):
    reply_id = _start(client, stream=True)
    deltas, text, numbers = _streamed(client.get(f"/v1/responses/{reply_id}?stream=true"))
    assert deltas == text == ASK
    assert [n for n in numbers if n is not None] == list(range(len(_events(1, provider.said[reply_id]))))


@pytest.mark.parametrize("known", [True, False])
def test_a_stream_goes_on_where_the_client_left_it(client, provider, store, known):  # noqa: F811
    """Wherever the connection broke, the client has the whole text in the end, each part of it once."""
    reply_id = _start(client, stream=True)
    if not known:
        _forget(store)
    whole = client.get(f"/v1/responses/{reply_id}?stream=true")
    events = [json.loads(line[6:]) for line in whole.text.splitlines() if line.startswith("data: {")]
    expected = ASK if known else MASKED
    for last in range(0, events[-1]["sequence_number"], 3):
        cut = next(i for i, e in enumerate(events) if e.get("sequence_number") == last)
        before = "".join(e.get("delta", "") for e in events[: cut + 1])
        rest = client.get(f"/v1/responses/{reply_id}?stream=true&starting_after={last}&include_obfuscation=false")
        deltas, text, numbers = _streamed(rest)
        assert before + deltas == text == expected, last
        assert next(n for n in numbers if n is not None) == last + 1
        assert provider.targets[-1] == f"GET /v1/responses/{reply_id}?stream=true&include_obfuscation=false"


def test_a_stream_without_values_is_asked_for_as_the_client_did(client, provider):
    reply_id = _start(client, "Hello there")
    _streamed(client.get(f"/v1/responses/{reply_id}?stream=true&starting_after=2"))
    assert provider.targets[-1].endswith("?stream=true&starting_after=2")


def test_an_error_of_the_provider_is_passed_on(client):
    for path in ("resp_77", "resp_77?stream=true"):
        got = client.get(f"/v1/responses/{path}")
        assert got.status_code == 404 and "resp_77" in got.text


def test_a_provider_that_does_not_stream_is_answered_whole(client, provider, monkeypatch):
    reply_id = _start(client)
    real = Provider.__call__
    monkeypatch.setattr(Provider, "__call__", lambda self, request: real(self, httpx.Request("GET", request.url.copy_with(query=None))))
    assert _text(client.get(f"/v1/responses/{reply_id}?stream=true")) == ASK


@pytest.mark.parametrize("stream", [False, True])
def test_a_stored_chat_completion_shows_them_too(client, provider, stream):
    body = {"model": "m", "messages": [{"role": "user", "content": ASK}], "store": True, "stream": stream}
    assert client.post("/v1/chat/completions", json=body).status_code == 200
    got = client.get("/v1/chat/completions/chatcmpl_1")
    assert got.json()["choices"][0]["message"]["content"] == ASK and HEADER not in got.headers
    assert client.get("/v1/chat/completions/chatcmpl_1/messages").json()["data"][0]["content"] == ASK
    other = client.get("/v1/chat/completions/chatcmpl_1", headers={"Authorization": f"Bearer {OTHER_KEY}"})
    assert other.json()["choices"][0]["message"]["content"] == MASKED and other.headers[HEADER] == "unknown"


def test_a_chat_completion_that_is_not_stored_leaves_no_copy(client, store):  # noqa: F811
    for stored in ({}, {"store": False}, {"store": None}):
        client.post("/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": ASK}], **stored})
    copies = [n for n in store.fake.keys() if n.startswith("vault:reply:")] if store.fake else previous_turns.memory_store._copies
    assert not copies


@pytest.mark.parametrize(
    "method, path, expected",
    [
        ("GET", "/v1/responses/resp_1", "resp_1"),
        ("GET", "/openai/v1/responses/resp_1/", "resp_1"),
        ("GET", "/v1/responses/resp_1/input_items", "resp_1"),
        ("GET", "/v1/chat/completions/chatcmpl-1/messages", "chatcmpl-1"),
        ("POST", "/v1/responses/resp_1/cancel", "resp_1"),
        ("POST", "/v1/responses/resp_1", None),
        ("POST", "/v1/responses/compact", None),
        ("POST", "/v1/responses/input_tokens", None),
        ("DELETE", "/v1/responses/resp_1", None),
        ("GET", "/v1/chat/completions", None),
        ("GET", "/v1/responses/resp_1/other", None),
        ("GET", "/v1/files/file_1/content", None),
    ],
)
def test_which_requests_show_a_stored_reply(method, path, expected):
    assert stored_replies.reply_id(method, path) == expected
