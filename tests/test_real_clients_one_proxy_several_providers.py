"""The real OpenAI, Anthropic and Gemini SDKs through ONE running proxy that holds a key for each.

UPSTREAM_BASE_URL is not set, so the path of each request decides where it goes. Each provider has its
own stand-in, which records every path and header it gets. No stand-in may see a request of another
SDK, the key of another provider, the client's key or a real value. The last part adds providers of
EXTRA_PROVIDERS to the same proxy: a local model server without a key, and a gateway with its own.

The helpers, the seed and SHIELD_REQUIRE_SDKS are those of test_real_clients_under_each_profile.py.
"""

from __future__ import annotations

import json
import random
import secrets
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import pytest

from llm_shield_proxy.api.upstream_credential import KEY_HEADERS
from tests import test_real_clients_under_each_profile as real
from tests.recipe_harness import CLIENT_KEY, MODEL, Stub, _cut, free_port, running_proxy, running_stub

openai, anthropic, genai = real.openai, real.anthropic, real._sdk("google.genai")
if anthropic is None:
    pytest.skip("the anthropic package is not installed", allow_module_level=True)

SETTINGS = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY", "gemini": "GEMINI_API_KEY"}
KEYS = {name: f"held-{name}-{secrets.token_hex(12)}" for name in SETTINGS}
SENT_AS = {
    "openai": {"authorization": f"Bearer {KEYS['openai']}"},
    "anthropic": {"x-api-key": KEYS["anthropic"]},
    "gemini": {"x-goog-api-key": KEYS["gemini"]},
}
OWN_PATHS = {
    "openai": {"/v1/chat/completions", "/v1/models"},
    "anthropic": {"/v1/messages", "/v1/models"},
    "gemini": {"/v1/models", f"/v1/models/{MODEL}:generateContent", f"/v1/models/{MODEL}:streamGenerateContent"},
}


class Recorder(real.Provider):
    """The stand-in of the other file, which also records the headers, lists models and speaks Gemini."""

    fresh: dict[str, str] = {}

    def do_GET(self) -> None:
        self.server.headers.append({name.lower(): value for name, value in self.headers.items()})
        self.server.record(self.path.partition("?")[0], "")
        models = [{"id": MODEL, "name": f"models/{MODEL}", "object": "model", "type": "model", "created": 1,
                   "owned_by": "x", "display_name": "x", "created_at": "2026-12-01T10:00:00Z"}]  # fmt: skip
        self._json({"object": "list", "data": models, "models": models, "has_more": False})

    def do_POST(self) -> None:
        self.server.headers.append({name.lower(): value for name, value in self.headers.items()})
        path, _, query = self.path.partition("?")
        if "/models/" not in path:
            super().do_POST()
            return
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        self.server.record(path, body)
        email, phone = real._CONTACT.findall(body)[-1]
        text = f"Send it to {email} or call {phone}. My own address is {self.made.own_address}, any time."
        parts: list[Any] = [{"text": piece} for piece in _cut(text)]
        if '"tools"' in body and "functionResponse" not in body:
            parts = [{"functionCall": {"id": self.made.new_id("", 8), "name": "send_mail", "args": {"to": email}}}]
        if query == "alt=sse":
            self._sse([{"candidates": [{"index": 0, "content": {"role": "model", "parts": [part]}}]} for part in parts])
        else:
            parts = parts if len(parts) == 1 else [{"text": text}]
            self._json({"candidates": [{"index": 0, "content": {"role": "model", "parts": parts}, "finishReason": "STOP"}]})


class Gemini:
    """An application on google-genai, with its default API version."""

    def __init__(self, url: str, stream: bool, _round: int) -> None:
        self.client, self.stream = genai.Client(api_key=CLIENT_KEY, http_options={"base_url": url}), stream
        self.contents: list[Any] = []

    def say(self, text: str) -> None:
        self.contents.append({"role": "user", "parts": [{"text": text}]})

    def answer(self, call_id: str, result: str) -> None:
        response = {"id": call_id, "name": "send_mail", "response": {"result": result}}
        self.contents.append({"role": "user", "parts": [{"function_response": response}]})

    def send(self, tools: bool = False) -> tuple[str, list[tuple[str, str]]]:
        function = {"name": "send_mail", "parameters_json_schema": real.SCHEMA}
        config = {"tools": [{"function_declarations": [function]}]} if tools else None
        ask = self.client.models.generate_content_stream if self.stream else self.client.models.generate_content
        reply = ask(model=MODEL, contents=self.contents, config=config)
        parts = [part for one in (reply if self.stream else [reply]) for part in one.candidates[0].content.parts or []]
        self.contents.append({"role": "model", "parts": parts})
        calls = [part.function_call for part in parts if part.function_call]
        return "".join(part.text or "" for part in parts), [(call.id, json.dumps(call.args)) for call in calls]


APPS: dict[str, Any] = {"openai": real.Chat, "anthropic": real.Messages, **({"gemini": Gemini} if genai else {})}


@pytest.fixture(scope="module")
def stand_ins() -> Iterator[dict[str, Stub]]:
    with running_stub(Recorder) as one, running_stub(Recorder) as two, running_stub(Recorder) as three:
        yield {"openai": one, "anthropic": two, "gemini": three}


@pytest.fixture(autouse=True)
def made(request: pytest.FixtureRequest, stand_ins: dict[str, Stub]) -> real.Made:
    print(f"REAL_CLIENTS_SEED={real.SEED}")  # pytest shows this only when the test fails
    real.Provider.made = real.Made(random.Random(f"{real.SEED} {request.node.name}"))
    for stand_in in stand_ins.values():
        stand_in.requests.clear()
        stand_in.headers.clear()
    return real.Provider.made


@contextmanager
def one_proxy(stand_ins: dict[str, Stub], folder: Path, *held: str, **settings: str) -> Iterator[str]:
    keys = {SETTINGS[name]: KEYS[name] for name in held}
    with running_proxy({name: stub.url for name, stub in stand_ins.items()}, folder, **keys, **settings) as url:
        yield url


@pytest.fixture(scope="module", params=real.PROFILES)
def shield(request, stand_ins, tmp_path_factory) -> Iterator[tuple[str, str]]:
    with one_proxy(stand_ins, tmp_path_factory.mktemp(request.param), *SETTINGS, SHIELD_PROFILE=request.param) as url:
        yield request.param, url


def _check_stand_ins(stand_ins: dict[str, Stub], people: list[tuple[str, str]]) -> None:
    held = {*KEYS.values(), CLIENT_KEY}
    for name, stand_in in stand_ins.items():
        assert {path for path, _ in stand_in.requests} <= OWN_PATHS[name], f"{name}: {stand_in.requests}"
        assert len(stand_in.headers) == len(stand_in.requests)
        for headers in stand_in.headers:
            # Its own key, in its own header, and no other key anywhere.
            assert {k: v for k, v in headers.items() if any(key in v for key in held)} == SENT_AS[name]
        everything = json.dumps([stand_in.requests, stand_in.headers])
        assert not [value for person in people for value in person if value in everything], f"a real value reached {name}"


@pytest.mark.parametrize("stream", [False, True], ids=["whole", "streamed"])
def test_the_sdks_take_turns_on_one_proxy(shield, stand_ins, made, stream):
    profile, url = shield
    people = []
    for number in range(real.ROUNDS):
        talks = {name: app(url, stream, number) for name, app in APPS.items()}
        asked = {name: real._person(made) for name in talks}
        found = {name: real._person(made) for name in talks}
        people += [*asked.values(), *found.values()]
        calls = {}
        for name, talk in talks.items():
            talk.say(real._about(asked[name]))
            _, [(call_id, arguments)] = talk.send(tools=True)
            assert json.loads(arguments) == {"to": asked[name][0]}
            calls[name] = call_id
        for name, talk in talks.items():  # each second turn comes after the other SDKs' first ones
            talk.answer(calls[name], real._about(found[name]))
            text, _ = talk.send(tools=True)
            real._check_text(text, found[name], profile, made.own_address)
    assert [len(stand_ins[name].requests) for name in APPS] == [2 * real.ROUNDS] * len(APPS)
    _check_stand_ins(stand_ins, people)


def _list_models(name: str, url: str) -> list[str]:
    if name == "gemini":
        gemini = genai.Client(api_key=CLIENT_KEY, http_options={"base_url": url})  # closed when no name holds it
        return [model.name for model in gemini.models.list()]
    client = real._openai_client(url) if name == "openai" else anthropic.Anthropic(base_url=url, api_key=CLIENT_KEY)
    return [model.id for model in client.models.list()]


def test_each_sdk_lists_the_models_of_its_own_provider(shield, stand_ins):
    for turn in range(1, 3):
        for name in APPS:
            assert _list_models(name, shield[1])
            assert len(stand_ins[name].requests) == turn
    _check_stand_ins(stand_ins, [])


@pytest.mark.parametrize("missing", APPS)
def test_a_missing_key_is_named_and_nothing_leaves(missing, stand_ins, made, tmp_path):
    with one_proxy(stand_ins, tmp_path, *(name for name in SETTINGS if name != missing)) as url:
        talk = APPS[missing](url, False, 0)
        talk.say(real._about(real._person(made)))
        for call in (talk.send, lambda: _list_models(missing, url)):
            with pytest.raises(Exception, match=f"Set {SETTINGS[missing]} on the proxy") as error:
                call()
            assert 400 in (getattr(error.value, "status_code", None), getattr(error.value, "code", None))
        assert not any(stand_in.requests for stand_in in stand_ins.values())
        for name in APPS.keys() - {missing}:  # the others still work on the same proxy
            assert _list_models(name, url)
    _check_stand_ins(stand_ins, [])


# ---- Providers with a name --------------------------------------------------------------------

ROUTER_KEY = f"held-router-{secrets.token_hex(12)}"
NAMED_SENT_AS = {**SENT_AS, "ollama": {}, "router": {"authorization": f"Bearer {ROUTER_KEY}"}}
# The OpenAI SDK three times: the cloud, a local server without a key, a gateway with a key of its own.
NAMED_APPS: dict[str, tuple[Any, str]] = {
    "openai": (real.Chat, ""), "ollama": (real.Chat, "/ollama"), "anthropic": (real.Messages, ""), "router": (real.Chat, "/router"),
}  # fmt: skip


@pytest.fixture(scope="module")
def named_stand_ins() -> Iterator[dict[str, Stub]]:
    with running_stub(Recorder) as one, running_stub(Recorder) as two, running_stub(Recorder) as three, running_stub(Recorder) as four:
        yield {"openai": one, "anthropic": two, "ollama": three, "router": four}


@contextmanager
def named_proxy(stand_ins: dict[str, Stub], folder: Path, ollama: str = "", **settings: str) -> Iterator[str]:
    for stand_in in stand_ins.values():
        stand_in.requests.clear()
        stand_in.headers.clear()
    named = f"ollama={ollama or stand_ins['ollama'].url},router={stand_ins['router'].url}/v1 ROUTER_KEY"
    cloud = {name: stand_ins[name] for name in ("openai", "anthropic")}
    with one_proxy(cloud, folder, *cloud, EXTRA_PROVIDERS=named, ROUTER_KEY=ROUTER_KEY, **settings) as url:
        yield url


def _check_named(stand_ins: dict[str, Stub], people: list[tuple[str, str]], rounds: int) -> None:
    for name, stand_in in stand_ins.items():
        assert [path for path, _ in stand_in.requests] == ["/v1/messages" if name == "anthropic" else "/v1/chat/completions"] * rounds
        for headers in stand_in.headers:
            assert {key: value for key, value in headers.items() if key in KEY_HEADERS} == NAMED_SENT_AS[name], name
            assert not [key for key in (CLIENT_KEY, *KEYS.values(), ROUTER_KEY) if key in json.dumps(headers) and key not in str(NAMED_SENT_AS[name])]
        everything = json.dumps([stand_in.requests, stand_in.headers])
        assert not [value for person in people for value in person if value in everything], f"a real value reached {name}"


@pytest.mark.parametrize("profile", real.PROFILES)
def test_a_local_model_and_a_gateway_next_to_the_cloud(profile, named_stand_ins, made, tmp_path):
    people = []
    with named_proxy(named_stand_ins, tmp_path, SHIELD_PROFILE=profile) as url:
        for number in range(2 * real.ROUNDS):
            talks = {name: app(url + prefix, number % 2 == 1, number // 2) for name, (app, prefix) in NAMED_APPS.items()}
            asked, found = ({name: real._person(made) for name in talks} for _ in range(2))
            people += [*asked.values(), *found.values()]
            calls = {}
            for name, talk in talks.items():
                talk.say(real._about(asked[name]))
                _, [(calls[name], arguments)] = talk.send(tools=True)
                assert json.loads(arguments) == {"to": asked[name][0]}
            for name, talk in talks.items():
                talk.answer(calls[name], real._about(found[name]))
                text, _ = talk.send(tools=True)
                real._check_text(text, found[name], profile, made.own_address)
    _check_named(named_stand_ins, people, 4 * real.ROUNDS)


@pytest.mark.parametrize("fallback", [False, True], ids=["no fallback", "FALLBACK_BASE_URL set"])
def test_a_local_server_that_is_down_is_an_error_and_no_other_is_asked(fallback, named_stand_ins, made, tmp_path):
    settings = {"FALLBACK_BASE_URL": named_stand_ins["openai"].url, "FALLBACK_API_KEY": KEYS["openai"]} if fallback else {}
    with named_proxy(named_stand_ins, tmp_path, ollama=f"http://127.0.0.1:{free_port()}", MAX_RETRIES="0", **settings) as url:
        for stream in (False, True):
            talk = real.Chat(url + "/ollama", stream, 0)
            talk.say(real._about(real._person(made)))
            with pytest.raises(openai.APIError):
                talk.send()
        typo = real.Chat(url + "/olama", False, 0)
        typo.say(real._about(real._person(made)))
        with pytest.raises(openai.BadRequestError, match="/ollama/, /router/"):
            typo.send()
        assert not any(stand_in.requests for stand_in in named_stand_ins.values())


@pytest.mark.parametrize("profile", real.PROFILES)
def test_a_local_server_at_upstream_base_url_needs_no_key(profile, named_stand_ins, made, tmp_path):
    local = named_stand_ins["ollama"]
    local.requests.clear()
    local.headers.clear()
    with running_proxy(local.url, tmp_path, UPSTREAM_API_KEY="", SHIELD_PROFILE=profile) as url:
        for number in range(2 * real.ROUNDS):
            person = real._person(made)
            talk = real.Chat(url, number % 2 == 1, number // 2)
            talk.say(real._about(person))
            text, _ = talk.send()
            real._check_text(text, person, profile, made.own_address)
            assert not [value for value in person if value in json.dumps(local.requests)]
    assert len(local.headers) == 2 * real.ROUNDS
    assert not [headers for headers in local.headers if headers.keys() & set(KEY_HEADERS) or CLIENT_KEY in json.dumps(headers)]
