"""LangChain and LlamaIndex agents through the proxy: two tool calls, then the answer.

The first tool must get the user's address and the second the one the first tool answered with.
The stub must see neither.
"""

from __future__ import annotations

import os

import pytest

from tests.recipe_harness import CLIENT_KEY, EMAIL, TOOL_ANSWER, TOOL_EMAIL, TOOLS_PROMPT, running_proxy, running_stub

if os.environ.get("RUN_TOOL_RECIPES") != "true":
    pytest.skip("runs the real libraries: set RUN_TOOL_RECIPES=true", allow_module_level=True)


@pytest.fixture(scope="module")
def stub_and_proxy(tmp_path_factory):
    with running_stub() as stub, running_proxy(stub.url, tmp_path_factory.mktemp("frameworks")) as proxy:
        yield stub, proxy


@pytest.fixture
def stub(stub_and_proxy):
    stub_and_proxy[0].requests.clear()
    return stub_and_proxy[0]


@pytest.fixture
def proxy(stub_and_proxy):
    return stub_and_proxy[1]


@pytest.fixture
def seen():
    return []


@pytest.fixture
def functions(seen):
    def look_up(address: str) -> str:
        """Look up the owner of an address."""
        seen.append(address)
        return TOOL_ANSWER

    def send_mail(address: str) -> str:
        """Send a mail to an address."""
        seen.append(address)
        return TOOL_ANSWER

    return [look_up, send_mail]


def check(stub, seen, answer, route):
    assert seen == [EMAIL, TOOL_EMAIL]
    assert TOOL_EMAIL in answer
    assert [path for path, _ in stub.requests] == [route] * 3
    stub.assert_only_stand_ins()


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("provider", ["openai", "openai-responses", "anthropic"])
def test_langchain(stub, proxy, functions, seen, provider, stream):
    from langchain.agents import create_agent
    from langchain_anthropic import ChatAnthropic
    from langchain_openai import ChatOpenAI

    if provider == "anthropic":
        model = ChatAnthropic(model="claude-sonnet-4-5", base_url=proxy, api_key=CLIENT_KEY)
        route = "/v1/messages"
    else:
        responses = provider == "openai-responses"
        model = ChatOpenAI(model="gpt-4o-mini", base_url=f"{proxy}/v1", api_key=CLIENT_KEY, use_responses_api=responses)
        route = "/v1/responses" if responses else "/v1/chat/completions"
    agent = create_agent(model, functions)
    question = {"messages": [{"role": "user", "content": TOOLS_PROMPT}]}
    if stream:
        # Token by token, as a chat page shows it.
        answer = "".join(
            piece.text for piece, _ in agent.stream(question, stream_mode="messages") if piece.type != "tool"
        )
    else:
        answer = agent.invoke(question)["messages"][-1].text
    check(stub, seen, answer, route)


@pytest.mark.parametrize("stream", [False, True])
async def test_llamaindex(stub, proxy, functions, seen, stream):
    from llama_index.core.agent.workflow import FunctionAgent
    from llama_index.llms.openai import OpenAI

    model = OpenAI(model="gpt-4o-mini", api_base=f"{proxy}/v1", api_key=CLIENT_KEY)
    agent = FunctionAgent(tools=functions, llm=model, streaming=stream)
    answer = str(await agent.run(TOOLS_PROMPT))
    check(stub, seen, answer, "/v1/chat/completions")
