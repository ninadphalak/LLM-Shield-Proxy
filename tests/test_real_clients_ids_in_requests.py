"""Real SDKs through a running proxy, under each SHIELD_PROFILE: the ids, sealed values and MCP server tokens of a
request reach the provider as the application gave them.

Each case makes one ordinary call ROUNDS times, each time with a new random value of a real provider's length and
alphabet, and compares it with what the stand-in provider received. An address in the text of the same call must not
arrive. tests/test_every_sdk_id_field_has_a_place.py covers every other id field, without a client.
"""

from __future__ import annotations

import base64
import json
import random
import re
import uuid
from typing import Any, Callable, Iterator

import pytest

from tests.recipe_harness import CLIENT_KEY, MODEL, Stub, StubHandler, running_proxy, running_stub
from tests.test_real_clients_under_each_profile import LETTERS, PROFILES, SEED, anthropic, genai, openai

ROUNDS = 40
ADDRESS = "marta.kowalczyk@corp-mail.org"
ASK = f"Write to {ADDRESS}."
CHAT = [{"role": "user", "content": ASK}]
_DIGITS_AND_LOWER = "0123456789abcdefghijklmnopqrstuvwxyz"


class Provider(StubHandler):
    """Answers every request with one object that all three SDKs accept, and records it."""

    def do_POST(self) -> None:
        self.server.record(self.path, self.rfile.read(int(self.headers["Content-Length"])).decode())
        self._json({"id": "x", "object": "x", "type": "message", "content": [], "output": [], "candidates": []})


@pytest.fixture(scope="module")
def provider() -> Iterator[Stub]:
    with running_stub(Provider) as stub:
        yield stub


@pytest.fixture(scope="module", params=PROFILES)
def url(request: pytest.FixtureRequest, provider: Stub, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    with running_proxy(provider.url, tmp_path_factory.mktemp(request.param), SHIELD_PROFILE=request.param) as address:
        yield address


Make = Callable[[random.Random], str]


def _id(prefix: str, length: int, alphabet: str = LETTERS) -> Make:
    return lambda rng: prefix + "".join(rng.choices(alphabet, k=length))


def _sealed(rng: random.Random) -> str:
    """As Anthropic writes an encrypted_index: a UUID and random bytes, in base64."""
    head = bytes.fromhex("128f010a2a0802180122") + b"$" + str(uuid.UUID(int=rng.getrandbits(128), version=4)).encode()
    return base64.b64encode(head + rng.randbytes(96)).decode()


def _signature(rng: random.Random) -> str:
    return base64.b64encode(rng.randbytes(260)).decode()


def _claude(client: Any, *turns: dict[str, Any], **extra: Any) -> None:
    client.beta.messages.create(model=MODEL, max_tokens=9, messages=[*CHAT, *turns, *(CHAT if turns else ())], **extra)


def _cited(value: str) -> dict[str, Any]:
    source = {"type": "web_search_result_location", "url": "https://www.example.org/a", "title": "x", "cited_text": "Mild."}
    text = {"type": "text", "text": "Mild.", "citations": [{**source, "encrypted_index": value}]}
    return {"role": "assistant", "content": [text]}


def _thought_in_a_batch(client: Any, value: str) -> None:
    thought = {"role": "assistant", "content": [{"type": "thinking", "thinking": "Mild.", "signature": value}]}
    params = {"model": MODEL, "max_tokens": 9, "messages": [*CHAT, thought, *CHAT]}
    client.messages.batches.create(requests=[{"custom_id": "one", "params": params}])


def _call_in_a_batch(client: Any, value: str) -> None:
    call = {"role": "assistant", "content": [{"type": "tool_use", "id": value, "name": "f", "input": {"to": ADDRESS}}]}
    result = {"role": "user", "content": [{"type": "tool_result", "tool_use_id": value, "content": "ok"}]}
    params = {"model": MODEL, "max_tokens": 9, "messages": [*CHAT, call, result]}
    client.messages.batches.create(requests=[{"custom_id": "one", "params": params}])


def _gemini(client: Any, value: str) -> None:
    client.models.generate_content(model=MODEL, contents=ASK, config={"cached_content": value})


_MCP = {"type": "mcp", "server_label": "crm", "server_url": "https://mcp.example.com/mcp"}
_CLAUDE_MCP = {"type": "url", "url": "https://mcp.example.com/mcp", "name": "crm"}
_FILE = _id("file-", 22)
CASES: dict[str, tuple[Any, Make, Callable[[Any, str], Any]]] = {
    "web search citation": (anthropic, _sealed, lambda a, x: _claude(a, _cited(x))),
    "thinking signature in a batch": (anthropic, _signature, _thought_in_a_batch),
    "tool call in a batch": (anthropic, _id("toolu_01", 22), _call_in_a_batch),
    "skill": (anthropic, _id("skill_01", 22), lambda a, x: _claude(
        a, container={"skills": [{"type": "custom", "skill_id": x, "version": "latest"}]})),
    "Anthropic MCP token": (anthropic, _id("", 40), lambda a, x: _claude(
        a, mcp_servers=[{**_CLAUDE_MCP, "authorization_token": x}])),
    "vector store file": (openai, _FILE, lambda o, x: o.vector_stores.files.create(
        vector_store_id="vs_1", file_id=x, attributes={"owner": ADDRESS})),
    "vector store files": (openai, _FILE, lambda o, x: o.vector_stores.create(name=ASK, file_ids=[x])),
    "batch file": (openai, _FILE, lambda o, x: o.batches.create(
        input_file_id=x, endpoint="/v1/chat/completions", completion_window="24h", metadata={"note": ASK})),
    "training file": (openai, _FILE, lambda o, x: o.fine_tuning.jobs.create(
        training_file=x, model=MODEL, metadata={"note": ASK})),
    "assistant": (openai, _id("asst_", 24), lambda o, x: o.beta.threads.runs.create(
        thread_id="thread_1", assistant_id=x, additional_instructions=ASK)),
    "tool output": (openai, _id("call_", 24), lambda o, x: o.beta.threads.runs.submit_tool_outputs(
        thread_id="thread_1", run_id="run_1", tool_outputs=[{"tool_call_id": x, "output": ASK}])),
    "files of an assistant": (openai, _FILE, lambda o, x: o.beta.assistants.create(
        model=MODEL, instructions=ASK, tool_resources={"code_interpreter": {"file_ids": [x]}})),
    "stored conversation": (openai, _id("call_", 24), lambda o, x: o.conversations.create(
        items=[{"type": "function_call_output", "call_id": x, "output": ASK}])),
    "OpenAI MCP token": (openai, _id("", 40), lambda o, x: o.responses.create(
        model=MODEL, input=ASK, tools=[{**_MCP, "authorization": x}])),
    "OpenAI MCP header": (openai, _id("Bearer ", 40), lambda o, x: o.responses.create(
        model=MODEL, input=ASK, tools=[{**_MCP, "headers": {"Authorization": x}}])),
    "Gemini cache": (genai, _id("cachedContents/", 40, _DIGITS_AND_LOWER), _gemini),
}  # fmt: skip


def _client(sdk: Any, url: str) -> Any:
    if sdk is genai:
        return genai.Client(api_key=CLIENT_KEY, http_options={"base_url": url})
    kind, base = (sdk.OpenAI, f"{url}/v1") if sdk is openai else (sdk.Anthropic, url)
    return kind(base_url=base, api_key=CLIENT_KEY, max_retries=0, timeout=30)


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
@pytest.mark.parametrize("name", CASES)
def test_the_value_reaches_the_provider_as_written(url: str, provider: Stub, name: str) -> None:
    sdk, make, call = CASES[name]
    if sdk is None:
        pytest.skip("this SDK is not installed")
    client, rng, changed = _client(sdk, url), random.Random(f"{SEED} {name}"), 0
    print(f"REAL_CLIENTS_SEED={SEED}")
    for _ in range(ROUNDS):
        provider.requests.clear()
        value = make(rng)
        call(client, value)
        [(_, body)] = provider.requests
        assert ADDRESS not in body, "the address in the text reached the provider"
        assert re.search(r"[\w.]+@[\w.]+", body), "the text of the request did not arrive"
        changed += json.dumps(value)[1:-1] not in body
    assert changed == 0, f"the provider got another value in {changed} of {ROUNDS} requests"
