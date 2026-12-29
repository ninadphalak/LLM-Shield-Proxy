"""Haystack's OpenAIChatGenerator, pipeline and Agent through the proxy, and the code of the guide.

The stub repeats the last message it got, so the reply shows whether a stand-in was restored. The
Python blocks of website/docs/guides/haystack.md run as they are written, apart from the proxy's port.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import textwrap

import pytest

from tests.recipe_harness import CLIENT_KEY, EMAIL, REPO_ROOT, StubHandler, _cut, running_proxy, running_stub

if os.environ.get("RUN_TOOL_RECIPES") != "true":
    pytest.skip("runs the real libraries: set RUN_TOOL_RECIPES=true", allow_module_level=True)

os.environ["HAYSTACK_TELEMETRY_ENABLED"] = "False"
pytest.importorskip("haystack", reason="needs haystack-ai")

from haystack import Pipeline  # noqa: E402
from haystack.components.agents import Agent  # noqa: E402
from haystack.components.builders import ChatPromptBuilder  # noqa: E402
from haystack.components.generators.chat import OpenAIChatGenerator  # noqa: E402
from haystack.dataclasses import ChatMessage  # noqa: E402
from haystack.tools import tool  # noqa: E402
from haystack.utils import Secret  # noqa: E402

GUIDE = (REPO_ROOT / "website/docs/guides/haystack.md").read_text(encoding="utf-8")
BLOCKS = [textwrap.dedent(body) for body in re.findall(r"^ *```python\n(.*?)^ *```$", GUIDE, re.DOTALL | re.MULTILINE)]
# The made-up address and number that the guide uses.
DOC_EMAIL, DOC_PHONE = "jane.doe@example.com", "+1 415 555 0132"
TEXT = f"Write to Jane Doe at {DOC_EMAIL} or call {DOC_PHONE}."


class HaystackStub(StubHandler):
    """Repeats the last message. Offered a tool, it first calls it with the address in the user's message."""

    def _chat(self, text, pieces, stream, call) -> None:
        request = json.loads(self.server.requests[-1][1])
        last = request["messages"][-1]
        content = last["content"]
        if isinstance(content, list):
            content = " ".join(part.get("text", "") for part in content)
        if request.get("tools") and last["role"] == "user":
            found = re.search(r"[\w.+-]+@[\w-]+(\.[\w-]+)+", content)
            assert found, "no address in the message"
            name = request["tools"][0]["function"]["name"]
            call = (f"call_{secrets.token_urlsafe(18)}", name, json.dumps({"to": found.group(0)}))
        reply = f"You wrote: {content}"
        super()._chat(reply, _cut(reply), stream, call)


@pytest.fixture(scope="module")
def stub_and_proxy(tmp_path_factory):
    with running_stub(HaystackStub) as stub:
        with running_proxy(stub.url, tmp_path_factory.mktemp("haystack")) as proxy:
            yield stub, proxy


@pytest.fixture
def stub(stub_and_proxy):
    stub_and_proxy[0].requests.clear()
    stub_and_proxy[0].headers.clear()
    return stub_and_proxy[0]


@pytest.fixture
def proxy(stub_and_proxy, monkeypatch):
    monkeypatch.setenv("SHIELD_CLIENT_KEY", CLIENT_KEY)
    return stub_and_proxy[1]


def make(proxy, **more):
    return OpenAIChatGenerator(
        api_key=Secret.from_env_var("SHIELD_CLIENT_KEY"), api_base_url=f"{proxy}/v1", model="gpt-4o-mini", **more
    )


def bodies(stub):
    """What the provider got. No real value of this file may be in any of it."""
    assert stub.requests, "nothing reached the stub"
    for _, body in stub.requests:
        for real in (EMAIL, DOC_EMAIL, DOC_PHONE):
            assert real not in body
    return [json.loads(body) for _, body in stub.requests]


@pytest.mark.parametrize("stream", [False, True])
def test_a_chat_is_restored(stub, proxy, stream):
    chunks = []
    callback = (lambda chunk: chunks.append(chunk.content)) if stream else None
    reply = make(proxy, streaming_callback=callback).run([ChatMessage.from_user(TEXT)])["replies"][0]
    assert reply.text == f"You wrote: {TEXT}"
    if stream:
        assert "".join(chunks) == reply.text
    (sent,) = bodies(stub)
    assert bool(sent.get("stream")) is stream
    # Names are not detected by default, and the guide says so.
    assert "Jane Doe" in sent["messages"][-1]["content"]


@pytest.mark.parametrize("stream", [False, True])
async def test_run_async_is_restored(stub, proxy, stream):
    chunks = []

    async def collect(chunk):
        chunks.append(chunk.content)

    generator = make(proxy)
    result = await generator.run_async([ChatMessage.from_user(TEXT)], streaming_callback=collect if stream else None)
    assert result["replies"][0].text == f"You wrote: {TEXT}"
    if stream:
        assert "".join(chunks) == result["replies"][0].text
    bodies(stub)


def test_a_pipeline_with_a_prompt_builder(stub, proxy):
    template = [ChatMessage.from_user("Write to {{ email }}, phone {{ phone }}.")]
    pipeline = Pipeline()
    pipeline.add_component("prompt_builder", ChatPromptBuilder(template=template, required_variables="*"))
    pipeline.add_component("llm", make(proxy))
    pipeline.connect("prompt_builder.prompt", "llm.messages")
    result = pipeline.run({"prompt_builder": {"email": DOC_EMAIL, "phone": DOC_PHONE}})
    assert result["llm"]["replies"][0].text == f"You wrote: Write to {DOC_EMAIL}, phone {DOC_PHONE}."
    bodies(stub)


def test_a_two_turn_chat_keeps_the_stand_in(stub, proxy):
    generator = make(proxy)
    history = [ChatMessage.from_user(f"My email is {DOC_EMAIL}.")]
    history.append(generator.run(history)["replies"][0])
    assert DOC_EMAIL in history[-1].text
    history.append(ChatMessage.from_user("Repeat my address."))
    assert generator.run(history)["replies"][0].text == "You wrote: Repeat my address."
    first, second = bodies(stub)
    assert second["messages"][0]["content"] == first["messages"][0]["content"]


@pytest.mark.parametrize("with_id", [False, True])
def test_a_labelled_value_repeated_without_its_label(stub, proxy, with_id):
    value = "Aa9!" + secrets.token_hex(6)
    header = {"extra_headers": {"X-Session-ID": secrets.token_hex(16)}} if with_id else {}
    generator = make(proxy)
    generator.run([ChatMessage.from_user(f"DB_PASS={value}")], generation_kwargs=header)
    generator.run([ChatMessage.from_user(f"log in with {value}")], generation_kwargs=header)
    first, second = bodies(stub)
    assert value not in json.dumps(first)
    assert (value in json.dumps(second)) is not with_id


def test_a_value_of_a_system_message_is_not_restored(stub, proxy):
    messages = [ChatMessage.from_system(f"The support address is {DOC_EMAIL}."), ChatMessage.from_user("Hello")]
    make(proxy).run(messages)
    (sent,) = bodies(stub)
    stand_in = sent["messages"][0]["content"].split()[-1].rstrip(".")
    reply = make(proxy).run([messages[0], ChatMessage.from_user(f"Repeat {stand_in}")])["replies"][0]
    assert DOC_EMAIL not in reply.text


@pytest.mark.parametrize("stream", [False, True])
def test_a_tool_call_and_an_agent_get_the_real_values(stub, proxy, stream):
    seen = []

    @tool
    def send_email(to: str) -> str:
        """Send the invoice to an email address."""
        seen.append(to)
        return f"sent to {to}"

    chunks = []
    callback = chunks.append if stream else None
    ask = [ChatMessage.from_user(f"Send the invoice to {DOC_EMAIL}.")]
    reply = make(proxy).run(ask, tools=[send_email], streaming_callback=callback)["replies"][0]
    assert reply.tool_calls[0].arguments == {"to": DOC_EMAIL}
    bodies(stub)

    stub.requests.clear()
    agent = Agent(chat_generator=make(proxy), tools=[send_email], streaming_callback=callback)
    result = agent.run(messages=ask)
    assert seen == [DOC_EMAIL]
    assert result["last_message"].text == f"You wrote: sent to {DOC_EMAIL}"
    first, second = bodies(stub)
    assert second["messages"][-1]["role"] == "tool"
    assert bool(chunks) is stream


@pytest.mark.parametrize("block", BLOCKS, ids=[f"block{n}" for n in range(1, len(BLOCKS) + 1)])
def test_the_code_of_the_guide_runs(stub, proxy, capsys, block):
    assert "http://localhost:8000/v1" in block
    exec(compile(block.replace("http://localhost:8000", proxy), "haystack.md", "exec"), {"__name__": "__main__"})
    assert DOC_EMAIL in capsys.readouterr().out
    bodies(stub)


def test_the_guide_has_its_code_and_matching_keys():
    assert len(BLOCKS) == 5
    assert re.findall(r"export VALID_VIRTUAL_KEYS=(\S+)", GUIDE) == re.findall(r"export SHIELD_CLIENT_KEY=(\S+)", GUIDE)
