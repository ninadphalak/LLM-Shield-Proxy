"""The real OpenAI SDK in a conversation that the provider keeps, with no X-Session-ID header.

Each turn sends only its new text and names the reply before it (`previous_response_id`). The
stand-in provider keeps the conversation and repeats every contact of it in each reply, so a
reply holds stand-ins of turns that this request does not repeat.
"""

from __future__ import annotations

import json
import time
from typing import Any, Iterator

import pytest

from tests.recipe_harness import MODEL, Stub, _cut, running_proxy, running_stub
from tests.test_real_clients_under_each_profile import (  # noqa: F401  # `made` is a fixture
    _CONTACT,
    PROFILES,
    ROUNDS,
    Provider,
    _about,
    _openai_client,
    _person,
    _repeat,
    made,
    openai,
    whole_and_streamed,
)

OTHER_CLIENT = "sk-proj-another-client-of-this-proxy"
HEADER = "x-shield-previous-response"


class KeepingProvider(Provider):
    """Keeps the contacts of each conversation under the ids of its replies."""

    kept: dict[str, list[tuple[str, str]]] = {}

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        self.server.record(self.path, body)
        request = json.loads(body)
        earlier = request.get("previous_response_id")
        if earlier and earlier not in self.kept:
            self._json({"error": {"message": f"No response found with id {earlier}."}}, 404)
            return
        contacts = list(dict.fromkeys([*self.kept.get(earlier, []), *_CONTACT.findall(body)]))
        self.fresh = {"resp_stub": self.made.response_id(), "msg_1": self.made.new_id("msg_", 48), "file": self.made.new_id("file-", 22)}
        self.kept[self.fresh["resp_stub"]] = contacts
        text = _reply_about(contacts)
        self._responses(text, _cut(text), bool(request.get("stream")), None)


def _reply_about(people: list[tuple[str, str]]) -> str:
    return " ".join(f"Write to {email} or call {phone}, any time." for email, phone in people)


@pytest.fixture(scope="module")
def provider() -> Iterator[Stub]:  # noqa: F811
    with running_stub(KeepingProvider) as stub:
        yield stub


@pytest.fixture(scope="module", params=PROFILES)
def shield_url(request: pytest.FixtureRequest, provider: Stub, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    folder = tmp_path_factory.mktemp(request.param)
    with running_proxy(provider.url, folder, SHIELD_PROFILE=request.param, ENABLE_OPEN_BYOK_PASSTHROUGH="true") as url:
        yield url


@pytest.fixture(scope="module", params=PROFILES)
def forgetful_url(request: pytest.FixtureRequest, provider: Stub, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """A proxy that keeps the values of a turn for one second."""
    folder = tmp_path_factory.mktemp(f"forgetful-{request.param}")
    with running_proxy(provider.url, folder, SHIELD_PROFILE=request.param, NEXT_TURN_VALUES_SECONDS="1") as url:
        yield url


def _ask(client: Any, stream: bool, text: str, previous: str | None = None) -> tuple[str, str, str | None]:
    """(the reply's text, its id, the header that says the earlier turn is not known)."""
    extra = {"previous_response_id": previous} if previous else {}
    raw = client.responses.with_raw_response.create(model=MODEL, input=text, stream=stream, **extra)
    reply = raw.parse()
    if stream:
        events = list(reply)
        pieces = "".join(event.delta for event in events if event.type == "response.output_text.delta")
        reply = events[-1].response
        assert pieces == reply.output_text, "the pieces and the finished reply differ"
    return reply.output_text, reply.id, raw.headers.get(HEADER)


@whole_and_streamed
def test_values_of_earlier_turns_come_back(shield_url, provider, made, stream):  # noqa: F811
    client = _openai_client(shield_url)

    def one_round(_number: int):
        ada, bob = _person(made), _person(made)
        text, first, header = _ask(client, stream, _about(ada))
        assert (text, header) == (_reply_about([ada]), None)
        text, second, header = _ask(client, stream, f"And one more. {_about(bob)}", first)
        assert (text, header) == (_reply_about([ada, bob]), None)
        text, third, header = _ask(client, stream, "Whom can I write to?", second)
        assert (text, header) == (_reply_about([ada, bob]), None)
        # A value sent again has the stand-in it had, so the provider still knows two people.
        text, _, header = _ask(client, stream, f"Once more. {_about(ada)}", third)
        assert (text, header) == (_reply_about([ada, bob]), None)
        return ada, bob

    _repeat(provider, one_round)


@whole_and_streamed
def test_another_client_gets_nothing_back(shield_url, provider, made, stream):  # noqa: F811
    client = _openai_client(shield_url)
    other = client.with_options(api_key=OTHER_CLIENT)

    def one_round(_number: int):
        ada = _person(made)
        _, first, _ = _ask(client, stream, _about(ada))
        text, second, header = _ask(other, stream, "Whom can I write to?", first)
        assert ada[0] not in text and ada[1] not in text and header == "unknown"
        # Nor in a later turn, which is told so too.
        text, _, header = _ask(other, stream, "And now?", second)
        assert ada[0] not in text and ada[1] not in text and header == "unknown"
        return (ada,)

    _repeat(provider, one_round)


@whole_and_streamed
def test_a_turn_whose_values_are_gone_is_a_clear_error(forgetful_url, provider, made, stream):  # noqa: F811
    client = _openai_client(forgetful_url)
    first_turns = [_ask(client, stream, _about(_person(made)))[1] for _ in range(ROUNDS)]
    time.sleep(1.5)
    provider.requests.clear()
    for first in first_turns:
        with pytest.raises(openai.BadRequestError) as caught:
            _ask(client, stream, "Whom can I write to?", first)
        assert caught.value.code == "earlier_turn_expired" and caught.value.param == "previous_response_id"
        assert "Start a new conversation" in caught.value.message and first not in caught.value.message
    assert not provider.requests, "a refused request reached the provider"


@whole_and_streamed
def test_a_conversation_from_before_the_proxy_goes_on(forgetful_url, provider, made, stream):  # noqa: F811
    client, direct = _openai_client(forgetful_url), _openai_client(provider.url)

    def one_round(_number: int):
        ada = _person(made)
        first = direct.responses.create(model=MODEL, input="Hello").id
        text, _, header = _ask(client, stream, _about(ada), first)
        assert (text, header) == (_reply_about([ada]), "unknown")
        return (ada,)

    _repeat(provider, one_round)
