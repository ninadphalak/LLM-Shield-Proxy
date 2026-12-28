---
slug: langchain-personal-data
title: "How to stop a LangChain app from sending personal data to the model provider"
description: Change the base URL and key of ChatOpenAI, keep the chain as it is, and add a pytest test that fails when an email address or card number reaches the provider.
authors: [ninad]
tags: [langchain]
date: 2026-12-31
---

At the end of this article, your LangChain app sends its requests through a local proxy that replaces the
personal data it recognises. The chain stays as it is. You also have a pytest test that fails if an invented
email address or card number reaches the provider.

{/* truncate */}

We ran everything with langchain 1.7.1, langchain-openai 1.8.11 and LLM-Shield-Proxy 1.15.0, the open-source
project behind this site. The commands are for bash.

## 1. See what LangChain offers

LangChain has its own tool for this, `PIIMiddleware`. Its
[documentation](https://docs.langchain.com/oss/python/langchain/middleware/built-in) lists five built-in
types: email, credit card, IP address, MAC address and URL. You can add your own with a regular expression or
a function. It can block a message, or redact, mask or hash the value. It runs in your process.

It is enough when all of these are true:

- You build an agent with `create_agent`. The middleware belongs to that agent, not to a plain chain such as
  `prompt | model`.
- The built-in types and your own patterns cover your data.
- The model, the tools and the reader can work without the real value.

We gave an agent a `send_mail` tool and this middleware with its default settings, and asked it to mail
`sarah@example.com`. The provider did not get the address. The tool was called with `[REDACTED_EMAIL]`. That
is right for a summary or a classification, but this tool needs the address.

By default the middleware checks user messages. Set `apply_to_tool_results=True` to check tool results too.

Use a proxy when a tool or the reader needs the real value back, or when several apps need the same rule.

## 2. Change two lines

Start the proxy with the key that your app will send, and with the provider key:

```bash
pip install "llm-shield-proxy>=1.15.0"
export VALID_VIRTUAL_KEYS=sk-local-test
export OPENAI_API_KEY=your-openai-key
llm-shield-proxy --host 127.0.0.1 --port 8110
```

Then give the model class the proxy's address and that key:

```python title="app.py"
import os

from langchain_core.prompts import ChatPromptTemplate
from langchain_openai import ChatOpenAI


def build_model():
    return ChatOpenAI(
        model="gpt-4o-mini",
        base_url=os.environ["LLM_BASE_URL"],
        api_key=os.environ["LLM_API_KEY"],
    )


def build_chain():
    prompt = ChatPromptTemplate.from_template("Summarise this ticket: {ticket}")
    return prompt | build_model()
```

Set `LLM_BASE_URL=http://127.0.0.1:8110/v1` and `LLM_API_KEY=sk-local-test` where the app runs. The app no
longer needs the provider key.

If your code creates `ChatOpenAI` without an address, you can leave the code alone. Set
`OPENAI_BASE_URL=http://127.0.0.1:8110/v1` and `OPENAI_API_KEY=sk-local-test` for the app.

**Embeddings need two changes.** `OpenAIEmbeddings` has its own `base_url`, so set that too. By default it
also turns text into token numbers before it sends it, and the proxy
[forwards token numbers as sent](/docs/features/data-protection-pii-redaction/request-field-coverage). Set
`check_embedding_ctx_length=False`, and it sends text. Then keep each text below the model's length limit
yourself.

## 3. Put a stand-in provider in your tests

The test needs to see what the provider sees. This `conftest.py` starts a small server in the provider's
place, and the proxy in front of it. The server repeats the last message, or calls the tool:

```python title="conftest.py"
import json
import os
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

received = []


def answer(request):
    last = request["messages"][-1]
    if request.get("tools") and last["role"] == "user":
        arguments = json.dumps({"address": last["content"].split()[-1]})
        function = {"name": "send_mail", "arguments": arguments}
        return {"tool_calls": [{"id": "call_1", "type": "function", "function": function}]}
    return {"content": "You wrote: " + last["content"]}


class Provider(BaseHTTPRequestHandler):
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        received.append(json.dumps(request, ensure_ascii=False))
        message = answer(request)
        if request.get("stream"):
            kind, text = "text/event-stream", message["content"]
            pieces = [{"delta": {"content": text[i : i + 5]}} for i in range(0, len(text), 5)]
            body = "".join(f"data: {self.reply(piece)}\n\n" for piece in pieces) + "data: [DONE]\n\n"
        else:
            kind, body = "application/json", self.reply({"message": {"role": "assistant", **message}})
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        self.wfile.write(body.encode())

    def reply(self, choice):
        return json.dumps({"id": "test", "model": "test", "choices": [{"index": 0, **choice}]})


@pytest.fixture(scope="session")
def proxy():
    server = ThreadingHTTPServer(("127.0.0.1", 8111), Provider)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    settings = {
        "VALID_VIRTUAL_KEYS": "sk-local-test",
        "UPSTREAM_BASE_URL": "http://127.0.0.1:8111",
        "UPSTREAM_API_KEY": "not-a-real-key",
    }
    command = ["llm-shield-proxy", "--host", "127.0.0.1", "--port", "8110"]
    with open("proxy.log", "w") as log:
        process = subprocess.Popen(command, env={**os.environ, **settings}, stdout=log, stderr=log)
    for _ in range(60):
        try:
            urllib.request.urlopen("http://127.0.0.1:8110/health")
            break
        except OSError:
            time.sleep(1)
    yield "http://127.0.0.1:8110/v1"
    process.terminate()
    server.shutdown()


@pytest.fixture
def provider(proxy, monkeypatch):
    received.clear()
    monkeypatch.setenv("LLM_BASE_URL", os.environ.get("TEST_BASE_URL", proxy))
    monkeypatch.setenv("LLM_API_KEY", "sk-local-test")
    return received
```

## 4. Write the test

```python title="test_personal_data.py"
import re

from langchain.agents import create_agent

from app import build_chain, build_model

EMAIL = "sarah@example.com"
CARD = "4111 1111 1111 1111"
TICKET = f"Refund order 77 for {EMAIL}, card {CARD}."


def assert_clean(received):
    assert received, "the provider got no request, so this test proves nothing"
    for body in received:
        assert EMAIL not in body
        assert re.sub(r"\D", "", CARD) not in re.sub(r"[\s-]", "", body)


def test_reply(provider):
    reply = build_chain().invoke({"ticket": TICKET}).text
    assert_clean(provider)
    assert "Refund order 77" in provider[0]
    assert EMAIL in reply and CARD in reply


def test_stream(provider):
    reply = "".join(chunk.text for chunk in build_chain().stream({"ticket": TICKET}))
    assert_clean(provider)
    assert EMAIL in reply and CARD in reply


def test_tool_call(provider):
    sent = []

    def send_mail(address: str) -> str:
        """Send a mail to an address."""
        sent.append(address)
        return f"Sent to {address}"

    agent = create_agent(build_model(), [send_mail])
    result = agent.invoke({"messages": [{"role": "user", "content": f"Mail {EMAIL}"}]})
    assert sent == [EMAIL]
    assert len(provider) == 2
    assert_clean(provider)
    assert EMAIL in result["messages"][-1].text
```

Each test checks that the provider did not get the real values, and that your app did. The first line of
`assert_clean` matters. Without it, the check would pass with no request at all.

Stop the proxy from step 2 first, because the test starts its own on the same port. Install pytest in the
environment of your app. The `llm-shield-proxy` command must be on the `PATH` there. Then run `pytest -q`:

```text
3 passed in 4.98s
```

For the ticket, the provider received this. The made-up values differ on each run:

```text
Summarise this ticket: Refund order 77 for aaron34@example.com, card 6011530349704478.
```

## 5. Watch the test fail

Send the same requests past the proxy, straight to the stand-in:

```bash
TEST_BASE_URL=http://127.0.0.1:8111/v1 pytest -q
```

```text
FAILED test_personal_data.py::test_reply - assert 'sarah@example.com' not in ...
FAILED test_personal_data.py::test_stream - assert 'sarah@example.com' not in...
FAILED test_personal_data.py::test_tool_call - assert 'sarah@example.com' not...
3 failed in 5.39s
```

If somebody later writes another address into `build_model`, the tests fail too, because the stand-in then
gets no request.

Now replace `build_chain` with your own chain, and add one planted value for each kind of data that your
users send.

You can use the same idea without the proxy. Point the app at the stand-in, take out the lines that check
the reply, and test `PIIMiddleware` or your own filter.

## Limits

- **Names of people are sent as written** with the default settings. Add a
  [name model](/docs/features/data-protection-pii-redaction/bring-your-own-name-model) if you need them
  replaced, and plant a name in the test.
- **Each model has its own address.** A second model class, a retriever or a tool that calls a provider
  itself goes past the proxy until you change it too.
- **Traces are separate.** If you turned on tracing, the tracing service gets the text from your process,
  with the real values.
- **The test covers only what you plant.** Detection is not complete, and a value that the model rewrites may
  not be restored. Read the [limitations page](/docs/limitations).

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented data only.
