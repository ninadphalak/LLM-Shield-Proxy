"""The real OpenAI and Anthropic SDKs through a running proxy, under each SHIELD_PROFILE.

The other tests of reply scanning call the app inside the test process, mostly with short ids such
as `call_1`. Here an application's own path is used: the SDK, HTTP, the proxy as a process, and a
stand-in provider whose replies have a real provider's shape: long random ids that are new in every
reply, embeddings of 1,536 numbers, tool calls. As a provider does, the stand-in refuses an id that
it did not issue. A random id is damaged only some of the time, so each case runs ROUNDS times.

A change that adds a profile, a scan or a route adds a case here.

The randomness is seeded. A failure prints the seed; REAL_CLIENTS_SEED=<seed> repeats it.
The SDKs are installed in the `container-tests` job of ci.yml, which sets SHIELD_REQUIRE_SDKS=1: a
missing SDK then fails the run. Everywhere else it is a skip.
"""

from __future__ import annotations

import base64
import importlib
import json
import os
import random
import re
import string
import struct
import uuid
from typing import Any, Callable, Iterator

import pytest

from tests.recipe_harness import CLIENT_KEY, MODEL, Stub, StubHandler, _cut, running_proxy, running_stub


def _sdk(name: str) -> Any:
    try:
        return importlib.import_module(name)
    except ImportError:
        if os.environ.get("SHIELD_REQUIRE_SDKS") == "1":
            raise
        return None


openai, anthropic = _sdk("openai"), _sdk("anthropic")
if openai is None:
    pytest.skip("the openai package is not installed", allow_module_level=True)

ROUNDS = 20
HEX = "0123456789abcdef"
LETTERS = string.ascii_letters + string.digits
SEED = os.environ.get("REAL_CLIENTS_SEED") or str(random.SystemRandom().randrange(10**9))
PROFILES = ["balanced", "strict", "permissive"]
SCHEMA = {"type": "object", "properties": {"to": {"type": "string"}}}
_CONTACT = re.compile(r"The contact is ([^\s\"]+), phone ([^\s\"]+) today")


# --- the stand-in provider ---------------------------------------------------------------------


class Made:
    """What the stand-in made up in one test: ids, vectors, pictures, addresses."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.issued: set[str] = set()
        self.calls = 0
        self.responses = 0
        self.vector: list[float] = []
        self.encoded = ""  # the picture or sound of the last reply
        self.own_address = ""  # an address the model wrote by itself in the last reply

    def new_id(self, prefix: str, length: int, alphabet: str = LETTERS) -> str:
        made = prefix + "".join(self.rng.choices(alphabet, k=length))
        self.issued.add(made)
        return made

    def call_id(self, prefix: str, length: int) -> str:
        """The provider's own form. Every fourth one is a UUID, as some compatible servers send."""
        self.calls += 1
        if self.calls % 4:
            return self.new_id(prefix, length)
        made = str(uuid.UUID(int=self.rng.getrandbits(128), version=4))
        made = made if self.calls % 8 else f"{prefix}{made}"
        self.issued.add(made)
        return made

    def response_id(self) -> str:
        """Hex, as OpenAI writes it, or one of three forms of compatible servers. The form changes with
        every fourth reply: a round of a tool call is two, and every other round names one by its id."""
        form = self.responses // 4 % 4
        self.responses += 1
        if form == 3:
            made = f"resp_{uuid.UUID(int=self.rng.getrandbits(128), version=4)}"
            self.issued.add(made)
            return made
        length, alphabet = [(48, HEX), (48, LETTERS), (24, LETTERS)][form]
        return self.new_id("resp_", length, alphabet)

    def encoded_bytes(self, header: bytes) -> str:
        self.encoded = base64.b64encode(header + self.rng.randbytes(6000)).decode()
        return self.encoded


def _ids_sent_back(node: Any) -> Iterator[str]:
    """Every id in a request that only the provider can have issued."""
    if isinstance(node, dict):
        yield from (node[key] for key in ("tool_call_id", "tool_use_id", "call_id", "previous_response_id") if node.get(key))
        if node.get("type") in ("function", "tool_use", "function_call") and node.get("id"):
            yield node["id"]
    for child in node.values() if isinstance(node, dict) else node if isinstance(node, list) else ():
        yield from _ids_sent_back(child)


class Provider(StubHandler):
    """The harness's stub, with a real provider's ids, encoded data and refusal of an unknown id."""

    made: Made
    fresh: dict[str, str]

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        self.server.record(self.path, body)
        request, made = json.loads(body), self.made
        unknown = [sent for sent in _ids_sent_back(request) if sent not in made.issued]
        contacts = _CONTACT.findall(body)
        if unknown or not contacts:
            message = f"No tool call found with id {unknown[0]}." if unknown else "The request holds no contact."
            StubHandler._json(self, {"error": {"message": message, "type": "invalid_request_error"}}, 400)
            return
        email, phone = contacts[-1]
        made.own_address = f"{''.join(made.rng.choices(string.ascii_lowercase, k=9))}@example.net"
        text = f"Send it to {email} or call {phone}. My own address is {made.own_address}, any time."
        messages = self.path.endswith("/messages")
        call = None
        answered = any(f'"{key}"' in body for key in ("tool_call_id", "tool_use_id", "function_call_output"))
        if request.get("tools") and not answered:
            new = made.call_id("toolu_01", 22) if messages else made.call_id("call_", 24)
            call = (new, "send_mail", json.dumps({"to": email}))
        self.fresh = {
            "chatcmpl-stub": made.new_id("chatcmpl-", 29),
            "resp_stub": made.response_id(),
            # OpenAI writes these two in hex, its call ids in letters and digits.
            "msg_stub": made.new_id("msg_01", 22),
            "msg_1": made.new_id("msg_", 48, HEX),
            f"fc_{call[0] if call else ''}": made.new_id("fc_", 48, HEX),
            "file": made.new_id("file-", 22),
        }
        stream = bool(request.get("stream"))
        if self.path.endswith("/embeddings"):
            self._embeddings(request)
        elif self.path.endswith("/images/generations"):
            picture = made.encoded_bytes(b"\x89PNG\r\n\x1a\n")
            self._json({"created": 1, "data": [{"b64_json": picture, "revised_prompt": text}]})
        elif "audio" in request.get("modalities", ()):
            sound = {"id": made.new_id("audio_", 24), "data": made.encoded_bytes(b"RIFF"), "expires_at": 1, "transcript": text}
            message = {"role": "assistant", "content": None, "audio": sound}
            choice = {"index": 0, "message": message, "finish_reason": "stop"}
            self._json({"id": "chatcmpl-stub", "object": "chat.completion", "created": 1, "model": MODEL, "choices": [choice]})
        elif messages:
            self._messages(text, _cut(text), stream, call)
        elif self.path.endswith("/responses"):
            self._responses(text, _cut(text), stream, call)
        else:
            self._chat(text, _cut(text), stream, call)

    def _embeddings(self, request: dict[str, Any]) -> None:
        packed = struct.pack("<1536f", *(self.made.rng.gauss(0, 0.025) for _ in range(1536)))
        self.made.vector = list(struct.unpack("<1536f", packed))
        as_base64 = request.get("encoding_format") == "base64"
        vector = base64.b64encode(packed).decode() if as_base64 else self.made.vector
        data = [{"object": "embedding", "index": 0, "embedding": vector}]
        self._json({"object": "list", "data": data, "model": MODEL, "usage": {"prompt_tokens": 9, "total_tokens": 9}})

    def _real(self, node: Any) -> Any:
        """The harness's fixed ids become the fresh ones, and a text of the Responses API cites a file."""
        if isinstance(node, list):
            return [self._real(child) for child in node]
        if isinstance(node, dict):
            node = {key: self._real(value) for key, value in node.items()}
            if node.get("type") == "output_text" and node["text"]:
                cited = {"type": "file_citation", "file_id": self.fresh["file"], "filename": "notes.txt", "index": 4}
                node["annotations"] = [cited]
            return node
        return self.fresh.get(node, node) if isinstance(node, str) else node

    def _json(self, value: Any, status: int = 200) -> None:
        super()._json(self._real(value), status)

    def _sse(self, events: list[Any], named: bool = False) -> None:
        super()._sse(self._real(events), named)


# --- the applications --------------------------------------------------------------------------
# `send` adds the reply to the conversation and returns (text, [(call id, arguments), ...]).


class Chat:
    def __init__(self, url: str, stream: bool, _round: int) -> None:
        self.client, self.stream = _openai_client(url), stream
        self.messages: list[Any] = []

    def say(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def answer(self, call_id: str, result: str) -> None:
        self.messages.append({"role": "tool", "tool_call_id": call_id, "content": result})

    def send(self, tools: bool = False) -> tuple[str, list[tuple[str, str]]]:
        function = {"name": "send_mail", "parameters": SCHEMA}
        extra: dict[str, Any] = {"tools": [{"type": "function", "function": function}]} if tools else {}
        reply = self.client.chat.completions.create(model=MODEL, messages=self.messages, stream=self.stream, **extra)
        if not self.stream:
            message = reply.choices[0].message
            self.messages.append(message)
            return message.content or "", [(call.id, call.function.arguments) for call in message.tool_calls or []]
        text, calls = "", {}
        for chunk in reply:
            for choice in chunk.choices:
                text += choice.delta.content or ""
                for part in choice.delta.tool_calls or []:
                    call = calls.setdefault(part.index, {"id": "", "arguments": ""})
                    call["id"] += part.id or ""
                    call["arguments"] += part.function.arguments or ""
        made = [{"id": c["id"], "type": "function", "function": {"name": "send_mail", "arguments": c["arguments"]}} for c in calls.values()]
        self.messages.append({"role": "assistant", "content": text or None, **({"tool_calls": made} if made else {})})
        return text, [(call["id"], call["arguments"]) for call in calls.values()]


class Responses:
    """Every other round names the earlier reply by its id; the rest send its items back."""

    def __init__(self, url: str, stream: bool, round_number: int) -> None:
        self.client, self.stream, self.by_id = _openai_client(url), stream, round_number % 2 == 1
        self.items: list[Any] = []
        self.extra: dict[str, Any] = {}

    def say(self, text: str) -> None:
        self.items.append({"role": "user", "content": text})

    def answer(self, call_id: str, result: str) -> None:
        self.items.append({"type": "function_call_output", "call_id": call_id, "output": result})

    def send(self, tools: bool = False) -> tuple[str, list[tuple[str, str]]]:
        if tools:
            self.extra["tools"] = [{"type": "function", "name": "send_mail", "parameters": SCHEMA, "strict": False}]
        reply = self.client.responses.create(model=MODEL, input=self.items, stream=self.stream, **self.extra)
        text = ""
        if self.stream:
            events = list(reply)
            text = "".join(event.delta for event in events if event.type == "response.output_text.delta")
            item_ids = {event.item_id for event in events if getattr(event, "item_id", None)}
            assert item_ids <= Provider.made.issued, "an item_id of the stream was changed"
            reply = events[-1].response
            assert text == reply.output_text, "the pieces and the finished reply differ"
        cited = [note.file_id for item in reply.output if item.type == "message" for part in item.content for note in part.annotations]
        assert set(cited) <= Provider.made.issued, "a file_id was changed"
        if self.by_id:
            self.items, self.extra["previous_response_id"] = [], reply.id
        else:
            self.items += reply.output
        return reply.output_text, [(item.call_id, item.arguments) for item in reply.output if item.type == "function_call"]


class Messages:
    def __init__(self, url: str, stream: bool, _round: int) -> None:
        self.client = anthropic.Anthropic(base_url=url, api_key=CLIENT_KEY, max_retries=0, timeout=30)
        self.stream = stream
        self.messages: list[Any] = []

    def say(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def answer(self, call_id: str, result: str) -> None:
        block = {"type": "tool_result", "tool_use_id": call_id, "content": result}
        self.messages.append({"role": "user", "content": [block]})

    def send(self, tools: bool = False) -> tuple[str, list[tuple[str, str]]]:
        extra: dict[str, Any] = {"tools": [{"name": "send_mail", "input_schema": SCHEMA}]} if tools else {}
        question = {"model": MODEL, "max_tokens": 200, "messages": self.messages, **extra}
        if self.stream:
            with self.client.messages.stream(**question) as events:
                reply = events.get_final_message()
        else:
            reply = self.client.messages.create(**question)
        self.messages.append({"role": "assistant", "content": reply.content})
        text = "".join(block.text for block in reply.content if block.type == "text")
        return text, [(block.id, json.dumps(block.input)) for block in reply.content if block.type == "tool_use"]


def _openai_client(url: str) -> Any:
    return openai.OpenAI(base_url=f"{url}/v1", api_key=CLIENT_KEY, max_retries=0, timeout=30)


# --- the tests ---------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def provider() -> Iterator[Stub]:
    with running_stub(Provider) as stub:
        yield stub


@pytest.fixture(scope="module", params=PROFILES)
def shield(request: pytest.FixtureRequest, provider: Stub, tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[str, str]]:
    """(profile, the root URL of a proxy that runs with it)."""
    profile = request.param
    with running_proxy(provider.url, tmp_path_factory.mktemp(profile), SHIELD_PROFILE=profile) as url:
        yield profile, url


@pytest.fixture(autouse=True)
def made(request: pytest.FixtureRequest) -> Made:
    """Seeded for each test by its name, so one test alone gets the values it had in the whole run."""
    print(f"REAL_CLIENTS_SEED={SEED}")  # pytest shows this only when the test fails
    Provider.made = Made(random.Random(f"{SEED} {request.node.name}"))
    return Provider.made


def _person(made: Made) -> tuple[str, str]:
    name = "".join(made.rng.choices(string.ascii_lowercase, k=8))
    return f"{name}@example.org", f"{made.rng.randrange(201, 990)}-555-01{made.rng.randrange(100):02d}"


def _about(person: tuple[str, str]) -> str:
    return f"The contact is {person[0]}, phone {person[1]} today."


def _repeat(provider: Stub, one_round: Callable[[int], tuple[tuple[str, str], ...]]) -> None:
    """Run the case ROUNDS times. `one_round` returns the people it wrote about."""
    failures = []
    for number in range(ROUNDS):
        provider.requests.clear()
        try:
            people = one_round(number)
            bodies = "\n".join(body for _, body in provider.requests)
            assert bodies, "nothing reached the provider"
            assert not [value for person in people for value in person if value in bodies], "a real value reached the provider"
        except Exception as error:  # an SDK error counts as a failed round
            failures.append(f"round {number}: {type(error).__name__}: {str(error)[:300]}")
    assert not failures, f"{len(failures)} of {ROUNDS} rounds failed (seed {SEED})\n" + "\n".join(failures[:5])


def _check_text(text: str, person: tuple[str, str], profile: str, own_address: str) -> None:
    """The caller's values are back. An address the model wrote is replaced under `strict` only."""
    start, end = f"Send it to {person[0]} or call {person[1]}. My own address is ", ", any time."
    assert text.startswith(start) and text.endswith(end), text
    written = text[len(start) : -len(end)]
    assert (written != own_address and "@example.net" not in written) if profile == "strict" else written == own_address, text


_needs_anthropic = pytest.mark.skipif(anthropic is None, reason="the anthropic package is not installed")
APPS = [Chat, Responses, pytest.param(Messages, marks=_needs_anthropic)]
every_app = pytest.mark.parametrize("app", APPS, ids=["chat", "responses", "anthropic"])
whole_and_streamed = pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])


@every_app
@whole_and_streamed
def test_a_text_reply(shield, provider, made, app, stream):
    profile, url = shield

    def one_round(number: int):
        person, talk = _person(made), app(url, stream, number)
        talk.say(_about(person))
        text, calls = talk.send()
        assert not calls
        _check_text(text, person, profile, made.own_address)
        return (person,)

    _repeat(provider, one_round)


@every_app
@whole_and_streamed
def test_a_tool_call_and_its_result(shield, provider, made, app, stream):
    profile, url = shield

    def one_round(number: int):
        asked, found, talk = _person(made), _person(made), app(url, stream, number)
        talk.say(_about(asked))
        _, [(call_id, arguments)] = talk.send(tools=True)
        assert json.loads(arguments) == {"to": asked[0]}
        talk.answer(call_id, _about(found))
        text, calls = talk.send(tools=True)  # the provider refuses an id that it did not issue
        assert not calls
        _check_text(text, found, profile, made.own_address)
        return asked, found

    _repeat(provider, one_round)


@pytest.mark.parametrize("encoding", ["base64", "float"])
def test_an_embedding(shield, provider, made, encoding):
    client = _openai_client(shield[1])
    # base64 is what the SDK asks for by itself.
    extra = {"encoding_format": "float"} if encoding == "float" else {}

    def one_round(_number: int):
        person = _person(made)
        reply = client.embeddings.create(model=MODEL, input=_about(person), **extra)
        assert json.loads(provider.requests[-1][1])["encoding_format"] == encoding
        assert list(reply.data[0].embedding) == made.vector, "the vector is not the one the provider sent"
        return (person,)

    _repeat(provider, one_round)


def test_a_picture(shield, provider, made):
    profile, url = shield
    client = _openai_client(url)

    def one_round(_number: int):
        person = _person(made)
        picture = client.images.generate(model=MODEL, prompt=_about(person)).data[0]
        assert picture.b64_json == made.encoded, "the picture is not the one the provider sent"
        _check_text(picture.revised_prompt, person, profile, made.own_address)
        return (person,)

    _repeat(provider, one_round)


@pytest.mark.parametrize("shield", ["strict"], indirect=True)
@pytest.mark.xfail(strict=True, raises=AssertionError, reason="reply scanning changes sound and pictures inside a chat reply")
def test_sound_in_a_chat_reply(shield, provider, made):
    client = _openai_client(shield[1])
    reply = client.chat.completions.create(
        model=MODEL, modalities=["text", "audio"], audio={"voice": "alloy", "format": "wav"},
        messages=[{"role": "user", "content": _about(_person(made))}],
    )  # fmt: skip
    assert reply.choices[0].message.audio.data == made.encoded, "the sound is not the one the provider sent"
