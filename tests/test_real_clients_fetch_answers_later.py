"""The real OpenAI SDK with answers that it fetches later: started in the background, polled, read as a
stream that breaks off and goes on, and cancelled. Two proxies, without X-Session-ID and with it."""

from __future__ import annotations

import json
from typing import Any, Iterator
from urllib.parse import parse_qs, urlsplit

import pytest

from tests.recipe_harness import MODEL, Stub, _cut, running_proxy, running_stub
from tests.test_real_clients_follow_up_turns import HEADER, OTHER_CLIENT, _reply_about
from tests.test_real_clients_under_each_profile import (  # noqa: F401  # `made` is a fixture
    _CONTACT,
    PROFILES,
    Provider,
    _about,
    _openai_client,
    _person,
    _repeat,
    made,
)


class BackgroundProvider(Provider):
    """Answers a request at once with a status, and has the text of the reply when it is fetched."""

    kept: dict[str, str] = {}

    def _real(self, node: Any) -> Any:
        return node

    def _reply(self, reply_id: str, status: str) -> dict[str, Any]:
        text = {"type": "output_text", "text": self.kept[reply_id], "annotations": []}
        message = {"id": f"msg_{reply_id[5:]}", "type": "message", "status": "completed", "role": "assistant", "content": [text]}
        return {
            "id": reply_id, "object": "response", "created_at": 1767225600, "model": MODEL, "status": status, "background": True,
            "output": [] if status == "queued" else [message], "parallel_tool_calls": True, "tool_choice": "auto", "tools": [],
        }  # fmt: skip

    def _events(self, reply_id: str) -> list[dict[str, Any]]:
        place = {"item_id": f"msg_{reply_id[5:]}", "output_index": 0, "content_index": 0}
        events: list[dict[str, Any]] = [{"type": "response.created", "response": self._reply(reply_id, "queued")}]
        text = self.kept[reply_id]
        events += [{"type": "response.output_text.delta", **place, "delta": piece, "logprobs": []} for piece in _cut(text)]
        events.append({"type": "response.output_text.done", **place, "text": text, "logprobs": []})
        events.append({"type": "response.completed", "response": self._reply(reply_id, "completed")})
        return [{**event, "sequence_number": number} for number, event in enumerate(events)]

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self.server.record(self.path, body)
        if self.path.endswith("/cancel"):
            return self._json(self._reply(self.path.split("/")[-2], "cancelled"))
        reply_id = self.made.response_id()
        self.kept[reply_id] = _reply_about(list(dict.fromkeys(_CONTACT.findall(body))))
        if json.loads(body).get("stream"):
            return self._sse(self._events(reply_id), named=True)
        self._json(self._reply(reply_id, "queued"))

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        reply_id = url.path.split("/")[3]
        if query.get("stream") == ["true"]:
            last = int(query.get("starting_after", ["-1"])[0])
            return self._sse([event for event in self._events(reply_id) if event["sequence_number"] > last], named=True)
        self._json(self._reply(reply_id, "completed"))


@pytest.fixture(scope="module")
def provider() -> Iterator[Stub]:
    with running_stub(BackgroundProvider) as stub:
        yield stub


@pytest.fixture(scope="module", params=PROFILES)
def shield_url(request: pytest.FixtureRequest, provider: Stub, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    folder = tmp_path_factory.mktemp(request.param)
    with running_proxy(provider.url, folder, SHIELD_PROFILE=request.param, ENABLE_OPEN_BYOK_PASSTHROUGH="true") as url:
        yield url


@pytest.mark.parametrize("session", [None, "a-session-of-this-test"])
def test_a_background_answer_has_the_values(shield_url, provider, made, session):  # noqa: F811
    client = _openai_client(shield_url).with_options(default_headers={"X-Session-ID": session} if session else {})

    def one_round(_number: int):
        ada = _person(made)
        started = client.responses.create(model=MODEL, input=_about(ada), background=True)
        assert started.status == "queued" and not started.output
        raw = client.responses.with_raw_response.retrieve(started.id)
        assert raw.parse().output_text == _reply_about([ada]) and HEADER not in raw.headers
        stopped = client.responses.cancel(started.id)
        assert (stopped.status, stopped.output_text) == ("cancelled", _reply_about([ada]))
        return (ada,)

    _repeat(provider, one_round)


def test_a_stream_that_breaks_off_goes_on(shield_url, provider, made):  # noqa: F811
    client = _openai_client(shield_url)

    def one_round(number: int):
        ada = _person(made)
        text, last, reply_id = "", 0, ""
        with client.responses.create(model=MODEL, input=_about(ada), background=True, stream=True) as stream:
            for event in stream:
                reply_id = event.response.id if event.type == "response.created" else reply_id
                text += event.delta if event.type == "response.output_text.delta" else ""
                # The proxy's own event, which ends a text that it held, has no number.
                last = getattr(event, "sequence_number", None) or last
                if last > 2 + 2 * number:
                    break
        for event in client.responses.retrieve(reply_id, stream=True, starting_after=last):
            text += event.delta if event.type == "response.output_text.delta" else ""
        assert text == event.response.output_text == _reply_about([ada])
        return (ada,)

    _repeat(provider, one_round)


def test_another_client_sees_markers(shield_url, provider, made):  # noqa: F811
    client = _openai_client(shield_url)
    other = client.with_options(api_key=OTHER_CLIENT)

    def one_round(_number: int):
        ada = _person(made)
        started = client.responses.create(model=MODEL, input=_about(ada), background=True)
        raw = other.responses.with_raw_response.retrieve(started.id)
        assert raw.parse().output_text == "Write to [EMAIL_REDACTED] or call [PHONE_REDACTED], any time."
        assert raw.headers[HEADER] == "unknown"
        return (ada,)

    _repeat(provider, one_round)
