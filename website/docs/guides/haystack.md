---
slug: /guides/haystack
title: Haystack through the proxy
sidebar_label: Haystack
description: Point Haystack's OpenAIChatGenerator at LLM-Shield-Proxy with api_base_url. Run with streaming, a pipeline and an Agent with a tool.
---

# Haystack through the proxy

There is no new component to install. You set `api_base_url` on Haystack's `OpenAIChatGenerator` to the
proxy. The proxy replaces the personal data and secrets that it detects with stand-ins, sends the
request to your provider, and puts the real values back in the reply.

This was run with the real `haystack-ai` and a stand-in for the provider, not with a real provider.

## Set it up

1. Install the proxy in its own virtual environment. It needs Python 3.11 or newer.

   ```bash
   pip install llm-shield-proxy
   ```

2. Start it. `OPENAI_API_KEY` is your provider key, which stays with the proxy. `VALID_VIRTUAL_KEYS` is
   the key that your application sends to the proxy. `sk-my-client-key` is an example, so choose a
   random one of your own.

   ```bash
   export OPENAI_API_KEY=your-provider-key
   export VALID_VIRTUAL_KEYS=sk-my-client-key
   llm-shield-proxy --host 127.0.0.1 --port 8000
   ```

3. In the shell that runs Haystack, install it and give it the client key.

   ```bash
   pip install haystack-ai
   export SHIELD_CLIENT_KEY=sk-my-client-key
   ```

4. Set `api_base_url`, with `/v1` at the end.

   ```python
   from haystack.components.generators.chat import OpenAIChatGenerator
   from haystack.dataclasses import ChatMessage
   from haystack.utils import Secret

   generator = OpenAIChatGenerator(
       api_key=Secret.from_env_var("SHIELD_CLIENT_KEY"),
       api_base_url="http://localhost:8000/v1",
       model="gpt-4o-mini",
   )

   result = generator.run([ChatMessage.from_user("Write to Jane Doe at jane.doe@example.com or call +1 415 555 0132.")])
   print(result["replies"][0].text)
   ```

The reply holds the real address and number. The provider got others in their place, for example:

```text
Haystack sent:          Write to Jane Doe at jane.doe@example.com or call +1 415 555 0132.
The provider received:  Write to Jane Doe at dangarner@example.org or call +7 624 676 3260.
```

The stand-ins differ on your machine. The name stays, because names are not detected with the default
settings.

## Streaming

Pass a `streaming_callback`. It gets the text with the real values, also when a stand-in is split over
several chunks.

```python
from haystack.components.generators.chat import OpenAIChatGenerator
from haystack.components.generators.utils import print_streaming_chunk
from haystack.dataclasses import ChatMessage
from haystack.utils import Secret

generator = OpenAIChatGenerator(
    api_key=Secret.from_env_var("SHIELD_CLIENT_KEY"),
    api_base_url="http://localhost:8000/v1",
    model="gpt-4o-mini",
    streaming_callback=print_streaming_chunk,
)

generator.run([ChatMessage.from_user("Write to Jane Doe at jane.doe@example.com or call +1 415 555 0132.")])
```

## In a pipeline

```python
from haystack import Pipeline
from haystack.components.builders import ChatPromptBuilder
from haystack.components.generators.chat import OpenAIChatGenerator
from haystack.dataclasses import ChatMessage
from haystack.utils import Secret

pipeline = Pipeline()
pipeline.add_component(
    "prompt_builder",
    ChatPromptBuilder(
        template=[ChatMessage.from_user("Write a two-line note to {{ name }} at {{ email }}, phone {{ phone }}.")],
        required_variables="*",
    ),
)
pipeline.add_component(
    "llm",
    OpenAIChatGenerator(
        api_key=Secret.from_env_var("SHIELD_CLIENT_KEY"),
        api_base_url="http://localhost:8000/v1",
        model="gpt-4o-mini",
    ),
)
pipeline.connect("prompt_builder.prompt", "llm.messages")

result = pipeline.run(
    {"prompt_builder": {"name": "Jane Doe", "email": "jane.doe@example.com", "phone": "+1 415 555 0132"}}
)
print(result["llm"]["replies"][0].text)
```

## A tool call with an Agent

The arguments of a tool call are restored too, so your tool gets the real address. What the tool returns
is replaced again before the provider sees it.

```python
from haystack.components.agents import Agent
from haystack.components.generators.chat import OpenAIChatGenerator
from haystack.dataclasses import ChatMessage
from haystack.tools import tool
from haystack.utils import Secret


@tool
def send_email(to: str) -> str:
    """Send the invoice to an email address."""
    print("send_email got:", to)
    return f"sent to {to}"


agent = Agent(
    chat_generator=OpenAIChatGenerator(
        api_key=Secret.from_env_var("SHIELD_CLIENT_KEY"),
        api_base_url="http://localhost:8000/v1",
        model="gpt-4o-mini",
    ),
    tools=[send_email],
)

result = agent.run(messages=[ChatMessage.from_user("Send the invoice to jane.doe@example.com.")])
print(result["last_message"].text)
```

## Session id

Haystack sends the whole chat history on each call, and the proxy replaces the values in it each time.
With one proxy process, a chat needs no extra setting.

An `X-Session-ID` header ties the calls of one conversation together. It matters for a password or key
that the proxy found by its label, such as `DB_PASS=...`. With the header, a later call that has the
value without the label is replaced too. Without it, that value goes to the provider as it is.

```python
import uuid

from haystack.components.generators.chat import OpenAIChatGenerator
from haystack.dataclasses import ChatMessage
from haystack.utils import Secret

generator = OpenAIChatGenerator(
    api_key=Secret.from_env_var("SHIELD_CLIENT_KEY"),
    api_base_url="http://localhost:8000/v1",
    model="gpt-4o-mini",
)

session = {"extra_headers": {"X-Session-ID": str(uuid.uuid4())}}  # one random id for each conversation
history = [ChatMessage.from_user("My email is jane.doe@example.com.")]
history.append(generator.run(history, generation_kwargs=session)["replies"][0])
print(history[-1].text)
history.append(ChatMessage.from_user("Which address did I give you?"))
print(generator.run(history, generation_kwargs=session)["replies"][0].text)
```

Use a random id and do not share it between users.

## Limits

- **Detection is not complete.** Names of people are not replaced unless you add a name model or a name
  service. Read the [limitations](../limitations.md) and try your own data before you rely on it.
- **Values in a system message do not come back by default.** The provider gets a stand-in, and so does
  your application if the model repeats it. See
  [values of a system prompt](../features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-system-prompt).
- **A model can rewrite a stand-in.** A part of a stand-in, or a date in another form, is not restored.
- **Only what goes through the proxy is covered.** This page covers `OpenAIChatGenerator`. Embedders and
  other generators were not run through the proxy for this page.
- **One more process.** You run and watch the proxy. When it is down, calls fail.
- **Another provider.** The steps above are for an OpenAI API key. For another provider or a local model,
  see [deployment](../deployment.md).

Tested with `haystack-ai` 3.6.0, the proxy of version 1.16.0 and a stand-in for the provider on 2026-12-29.
CI runs the newest `haystack-ai` every week.
