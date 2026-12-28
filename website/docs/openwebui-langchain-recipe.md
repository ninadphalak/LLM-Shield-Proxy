# LangChain and LlamaIndex through the proxy

Start the proxy as in the [quick start](proxy.md). Then give the model class the proxy's address and
one of its client keys. For Open WebUI see [its own page](guides/open-webui.md).

## LangChain

```bash
pip install langchain langchain-openai
```

```python
from langchain.agents import create_agent
from langchain_openai import ChatOpenAI

def send_mail(address: str) -> str:
    """Send a mail to an address."""
    return f"Sent to {address}"

model = ChatOpenAI(model="gpt-4o-mini", base_url="http://127.0.0.1:8000/v1", api_key="sk-my-client-key")
agent = create_agent(model, [send_mail])
answer = agent.invoke({"messages": [{"role": "user", "content": "Send a mail to sarah@example.com"}]})
print(answer["messages"][-1].text)
```

For Anthropic, use `ChatAnthropic(base_url="http://127.0.0.1:8000", ...)` from `langchain_anthropic`,
without `/v1`, and a proxy with `UPSTREAM_BASE_URL=https://api.anthropic.com`.

For `OpenAIEmbeddings`, the proxy's address is not enough. By default LangChain sends the input as
token ids, and the proxy forwards token ids as sent. Set `check_embedding_ctx_length=False`, as in
`OpenAIEmbeddings(base_url="http://127.0.0.1:8000/v1", api_key="sk-my-client-key", check_embedding_ctx_length=False)`;
LangChain then sends text, and the proxy replaces values in it.

Tested with langchain 1.7.1, langchain-openai 1.8.11 (Chat Completions and Responses) and
langchain-anthropic 1.9.3 on 2026-12-23

## LlamaIndex

```python
from llama_index.llms.openai import OpenAI

model = OpenAI(model="gpt-4o-mini", api_base="http://127.0.0.1:8000/v1", api_key="sk-my-client-key")
print(model.complete("Repeat this address: sarah@example.com"))
```

Embeddings and other models you set in `Settings` have an address of their own. Point each one at
the proxy, or its text goes past it.

Tested with llama-index-core 0.14.26 and llama-index-llms-openai 0.9.1 on 2026-12-23

## What was run

An agent with two tools, streamed and not: it called the first tool, then the second, then answered.
The tools got the real addresses, the answer held the real address, and the provider got neither,
also not in a tool's result.
