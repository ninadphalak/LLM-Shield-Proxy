---
slug: /proxy
title: LLM-Shield-Proxy quick start
sidebar_label: Quick start
sidebar_position: 1
description: LLM-Shield-Proxy is a self-hosted proxy for LLM APIs. It replaces personal data and secrets before a request reaches the model provider and restores them in the streamed reply. Try it in a minute with no API key, with Docker or pip.
keywords: [PII redaction proxy, LLM privacy gateway, OpenAI-compatible proxy, self-hosted, streaming, data masking]
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# LLM-Shield-Proxy

This page in other languages: [Deutsch](proxy.de.md), [français](proxy.fr.md).

LLM-Shield-Proxy is a self-hosted HTTP proxy for LLM APIs. It replaces the personal data and
secrets it detects (emails, card numbers, SSNs, API keys and more) before a request goes to the
model provider, and puts the original values back into the reply, streamed or not, before your
application sees it. Your application keeps the OpenAI or Anthropic SDK and changes only the base
URL and the key it sends.

Names of people are not replaced unless you configure a
[name model or a name service](features/data-protection-pii-redaction/bring-your-own-name-model.md).

This is the supported path. On every pull request, CI runs the commands below with both SDKs and a
stand-in for the provider. [What is tested, and how](what-is-tested.md) lists the other ways to run
the proxy and how each one is tested.

## Put it in front of your provider

The proxy needs two kinds of key:

- `VALID_VIRTUAL_KEYS`: the keys your clients send to the proxy. Any other key gets a 401.
- Your provider keys, such as `OPENAI_API_KEY` and `ANTHROPIC_API_KEY`: what the proxy sends upstream.
  Your clients never hold them. `-e OPENAI_API_KEY` hands the container the key that is already in your
  shell.

`sk-my-client-key` is a made-up client key. It is acceptable while the proxy listens on
`127.0.0.1` only, as it does here. Replace it before anything else can reach the port.

On Windows PowerShell, write each `docker` command on one line without the `\`.

One container serves OpenAI and Anthropic. The path your client calls decides where the request goes.
This needs version 1.16.0 or later.

```bash
export SHIELD_ENCRYPTION_KEY=$(openssl rand -hex 32)   # once; then keep it
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e SHIELD_ENCRYPTION_KEY \
  -e OPENAI_API_KEY \
  -e ANTHROPIC_API_KEY \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

Make a key once and keep it: with the same key a value has the same stand-in after the next start, so open
chats go on as they were. Without one, each start makes other stand-ins: the provider's prompt cache starts
again, and Claude's newer models refuse their own earlier thinking.

One provider key is enough, because `-e NAME` passes nothing when the variable is not set:

- With only an Anthropic key, a request for OpenAI gets HTTP 400 `provider_key_missing`, and the message
  says which key to set.
- With only an OpenAI key, a Claude request gets HTTP 400 with a message that says to set
  `ANTHROPIC_API_KEY`, and nothing is sent.

Gemini works the same way: add `-e GEMINI_API_KEY` and use Google's own SDK. Azure OpenAI, OpenRouter,
Groq and company gateways are not chosen by path. They need
[a name or an address](deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones).

### OpenAI

```python
from openai import OpenAI

client = OpenAI(api_key="sk-my-client-key", base_url="http://localhost:8000/v1")
reply = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Email the refund to sarah@example.com"}],
)
print(reply.choices[0].message.content)
```

### Anthropic

The same container:

```python
from anthropic import Anthropic

client = Anthropic(api_key="sk-my-client-key", base_url="http://localhost:8000")
reply = client.messages.create(
    model="claude-opus-5-6",
    max_tokens=1024,
    messages=[{"role": "user", "content": "Email the refund to sarah@example.com"}],
)
print("".join(block.text for block in reply.content if block.type == "text"))
```

### Without Docker

With Python 3.11 or later, after `pip install llm-shield-proxy`. For Anthropic, set
`ANTHROPIC_API_KEY` too, or in place of `OPENAI_API_KEY`. Do not set `UPSTREAM_BASE_URL`: it sends every
request to one address.

<Tabs groupId="shell">
<TabItem value="bash" label="bash">

```bash
export VALID_VIRTUAL_KEYS=sk-my-client-key
export SHIELD_ENCRYPTION_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")   # once; then keep it
export OPENAI_API_KEY=sk-your-openai-key
llm-shield-proxy --host 127.0.0.1 --port 8000
```

</TabItem>
<TabItem value="powershell" label="Windows PowerShell">

```powershell
$env:VALID_VIRTUAL_KEYS = "sk-my-client-key"
$env:SHIELD_ENCRYPTION_KEY = python -c "import secrets; print(secrets.token_hex(32))"   # once; then keep it
$env:OPENAI_API_KEY = "sk-your-openai-key"
llm-shield-proxy --host 127.0.0.1 --port 8000
```

</TabItem>
</Tabs>

### Check that it is working

The model received a made-up address, and the proxy put `sarah@example.com` back wherever the reply
repeated it. To see that the swap happened, ask the proxy what it redacted. The line holds the type
and the count, not the value:

<Tabs groupId="shell">
<TabItem value="bash" label="bash">

```bash
docker logs shield 2>&1 | grep -o '"entity_breakdown": {[^}]*}'
```

</TabItem>
<TabItem value="powershell" label="Windows PowerShell">

```powershell
docker logs shield 2>$null | Select-String -Pattern '"entity_breakdown": \{[^}]*\}' | ForEach-Object { $_.Matches.Value }
```

</TabItem>
</Tabs>

```
"entity_breakdown": {"EMAIL": 1}
```

With pip the same line is in the proxy's own terminal output. If the reply is an error, its
message says which key is wrong:

| Message starts with | Meaning |
|---|---|
| `Invalid Proxy API Key` | The key your client sent is not in `VALID_VIRTUAL_KEYS`. |
| `Upstream provider API Key is missing` | HTTP 400, or 500 up to 1.15.0. The provider key was not set in the shell that started the proxy. |
| `/v1/messages is a path of Anthropic` (or another path and provider) | HTTP 400. The proxy has no key for that provider. Set the one the message names and start the proxy again. |
| `Upstream provider answered HTTP 401` | The provider rejected the provider key. |

For another provider with an OpenAI-compatible API, give it
[a name in `EXTRA_PROVIDERS`](deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones), or set
`UPSTREAM_BASE_URL` and `UPSTREAM_API_KEY` to send every request to it.

### A model server of your own (Ollama, vLLM, LM Studio)

Your client sends a key from `VALID_VIRTUAL_KEYS`, as with any provider. The proxy does not pass it on.
A model server that asks for no key needs none here either. There are two ways. Both need version 1.16.0 or
later.

**Next to your cloud providers.** Give the server a name in
[`EXTRA_PROVIDERS`](deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones), and point the
client at `http://127.0.0.1:8000/ollama/v1`:

```bash
export VALID_VIRTUAL_KEYS=sk-my-client-key
export EXTRA_PROVIDERS="ollama=http://localhost:11434"
llm-shield-proxy --host 127.0.0.1 --port 8000
```

With `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` set as well, the same proxy serves them too.

**As the only provider.** Set `UPSTREAM_BASE_URL` to a local address, and point the client at
`http://127.0.0.1:8000/v1`:

```bash
export VALID_VIRTUAL_KEYS=sk-my-client-key
export UPSTREAM_BASE_URL=http://localhost:11434
llm-shield-proxy --host 127.0.0.1 --port 8000
```

A local address is `localhost`, `host.docker.internal`, a loopback or private IP address, or a name without
a dot, such as the Compose service `ollama`. Any other address needs `UPSTREAM_API_KEY`, or a name in
`EXTRA_PROVIDERS`.

In Windows PowerShell, write `$env:UPSTREAM_BASE_URL = "http://localhost:11434"`, and the same for the others.
Up to 1.15.0 only the second way exists, and it needs `UPSTREAM_API_KEY=unused` as well.

We ran Ollama 0.40.26 with the model `qwen2.5:0.5b` once by hand, on Windows, with the proxy on the same
computer and in Docker Desktop. Other OpenAI-compatible servers, such as vLLM and LM Studio, were tested with
a stand-in only.

With the proxy in Docker, `localhost` is the container itself, and the request gets HTTP 503,
`Could not connect to the upstream provider`. Use `host.docker.internal` for your machine:

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  --add-host=host.docker.internal:host-gateway \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e UPSTREAM_BASE_URL=http://host.docker.internal:11434 \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

With a named provider, write `-e EXTRA_PROVIDERS=ollama=http://host.docker.internal:11434` in place of the
`UPSTREAM_BASE_URL` line. No other setting is needed to reach a private address set in either.

On Linux, `--add-host` is what makes the name work, and a model server that listens on `127.0.0.1`
only still cannot be reached through it. Either make the model server listen on an address the
container can reach (keep it off networks you do not trust), or give the proxy the host's network:

```bash
docker run -d --name shield --network host \
  -e HOST=127.0.0.1 \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e UPSTREAM_BASE_URL=http://127.0.0.1:11434 \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

If `HTTP_PROXY` is set where the proxy runs, add `localhost` or the model server's host name to
`NO_PROXY`. Otherwise the requests to your model server go to that HTTP proxy.

### Requests the proxy does not handle

File uploads, audio transcription, image edits and Realtime sessions do not go through the proxy.
See [what to do instead](limitations.md#requests-it-does-not-handle).

To give one app or job different redaction rules, see
[Can I exclude a request?](policies.md#can-i-exclude-a-request)

### Personal data the model writes itself

The proxy puts back the values your request held. It does not redact personal data that the model
writes on its own, unless you set `ENABLE_RESPONSE_PII_REDACTION=true`. See
[Deployment](deployment.md).

### If your system prompt holds contact details

A value in your **system prompt** does not come back. A support bot whose prompt says "write to
help@acme.com" tells the customer a made-up address or phone number that looks real. A made-up
e-mail address uses a reserved domain such as `example.com`, so mail to it reaches nobody. A made-up
phone number can be a real one. If your prompt holds contact details, choose one:

- List your own contact details, so they are never replaced:
  `REDACTION_ALLOW_VALUES="help@acme.com,415-555-2671,(415) 555-2671"`. This is the simple answer.
  Write each value exactly as the prompt does: a phone number in another spelling is another value,
  so list every spelling the prompt uses. The provider then sees these values.
- Set `SYSTEM_PROMPT_VALUES=restore` when the prompt holds only your company's own data. The
  provider sees stand-ins and the reply has the real values. Do not use it when the prompt holds other
  people's data, such as documents found by a search, or a key or password: the end user can get back any value that
  stands in the system prompt.

More: [Values of a system prompt](features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-system-prompt).

Did this work first time? If not,
[tell me what was missing](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new?template=first-run-feedback.yml).

## See it work in one minute, with no API key

Install it in a virtual environment, then run the demo. To uninstall, delete the virtual
environment: that removes the proxy and every package it brought.

<Tabs groupId="shell">
<TabItem value="bash" label="bash">

```bash
python -m venv shield-venv
. shield-venv/bin/activate
pip install llm-shield-proxy
llm-shield-proxy demo
```

</TabItem>
<TabItem value="powershell" label="Windows PowerShell">

```powershell
python -m venv shield-venv
.\shield-venv\Scripts\pip install llm-shield-proxy
.\shield-venv\Scripts\llm-shield-proxy demo
```

</TabItem>
</Tabs>

The demo starts the proxy and a stub model provider on your machine, with the default
settings, and sends one chat request through the proxy. It prints what your app sent, what the
provider received and what your app got back:

```
Your app sent:
  Please reply to jane.doe@example.com or call +1 415 555 0123. My card is 4111 1111 1111 1111 and the deploy key is AKIAIOSF...

The provider received:
  Please reply to amaxwell@example.net or call +7 558 890 4669. My card is 3538062984274451 and the deploy key is AKIAZS4J...

Your app got back:
  The provider read: Please reply to jane.doe@example.com or call +1 415 555 0123. My card is 4111 1111 1111 1111 and the deploy key is AKIAIOSF...
```

The made-up values differ on each run, and the keys are cut short on this page. Below the three blocks it lists each type it replaced,
the time the proxy added (the median of 5 requests on your machine), and a line saying that
people's names are not caught with the default settings. Try your own text with
`llm-shield-proxy demo --text "..."`, a streamed reply with `--stream`, and JSON output with
`--json`. Exit status 0 means every value in the sample was replaced before the provider and
restored for your app. With `--text`, it covers only the values the default settings found.
The demo needs llm-shield-proxy 1.9.0 or newer. Every command is on the
[command line](cli.md) page.

## Run a leak check, with no API key

Both ways start the proxy and run a leak check through it. The check sends synthetic emails,
card numbers, SSNs and API keys, and plays the model provider itself, so it sees exactly
what the proxy forwarded. Nothing calls a real model.

### With Docker

Remove the container of an earlier run first: `docker rm -f shield`.

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-shield-demo \
  -e UPSTREAM_BASE_URL=http://127.0.0.1:8765 \
  -e UPSTREAM_API_KEY=unused \
  ghcr.io/ninadphalak/llm-shield-proxy:latest

docker exec shield pii-leak-benchmark selfcheck --wait 60 \
  --target-base-url http://127.0.0.1:8000/v1 --target-api-key sk-shield-demo
```

The image already contains the check, so there is nothing else to install. With `--wait 60` the
check waits up to 60 seconds for the proxy to answer. If the proxy does not start, the check
stops with one line and exit status 2, and the proxy's log says why. `--wait` needs
pii-leak-benchmark 0.8.0 or newer.

### With pip

Run it in a new empty folder outside your project: the trial proxy reads a `.env` in its folder or above it. The first three settings keep test records out of a real audit log and telemetry collector.

```bash
pip install llm-shield-proxy

AUDIT_DURABILITY=best_effort AUDIT_DURABLE_PATH= TELEMETRY_ENABLED=false \
  UPSTREAM_BASE_URL=http://127.0.0.1:8765 UPSTREAM_API_KEY=unused VALID_VIRTUAL_KEYS=sk-demo llm-shield-proxy --host 127.0.0.1 --port 4000 &

pii-leak-benchmark selfcheck --wait 60 --target-base-url http://127.0.0.1:4000/v1 --target-api-key sk-demo
```

Needs Python 3.11 or later. On Windows PowerShell, use the
[PowerShell version](conformance/ci.mdx).

### What you should see

```
  CLEAN

  No fixture value reached the upstream; required restore checks passed.
```

The report goes on to list the data types it tested and what it did not test. `NOT MEASURED` means the check got no
traffic from the proxy: make sure the proxy is still running, then run the last command
again. Stop the trial with `docker rm -f shield`, or `kill %1` for the pip one.

## How the pieces fit

| | What it is | Who uses it | Analogy |
| :--- | :--- | :--- | :--- |
| [The specification](conformance/specification-v1.md) | A written rulebook, with JSON schemas for the reports. No runtime code. | Anyone defining what "safe" means for streamed redaction | The safety standard |
| [`pii-leak-benchmark`](conformance/index.md) | An outside tester. It talks to a running gateway over HTTP, plays both the client and the model provider, and scores what leaked. | Auditors, researchers, and teams checking a gateway they run | The crash-test lab |
| [`chunk-invariance`](chunk-invariance.md) | A test library a developer adds to their own test suite: the output must not depend on how the stream is cut | Developers building streaming filters | The gauge on the factory line |
| LLM-Shield-Proxy | A working privacy gateway | Someone who needs a filter, or a gateway to compare against | A car built to the standard |

The proxy goes through the same lab as any other gateway.
`pip install pii-leak-benchmark` and `pip install chunk-invariance` each install on their own,
without the proxy. `pip install llm-shield-proxy` also installs `pii-leak-benchmark`.

## Next steps

| You want to | Read |
| :--- | :--- |
| Run it in Docker or Kubernetes | [Deployment](deployment.md) |
| See which data types it finds | [Supported types](features/data-protection-pii-redaction/supported-pii-types.md) |
| Understand the design | [Architecture](architecture.md) |
| See what is tested, and how | [What is tested](what-is-tested.md) |
| Know what it does not do | [Limitations](limitations.md) |
| Use it from LiteLLM | [Running behind LiteLLM](features/litellm-integration.md) |
| Use it with Open WebUI, LangChain or LlamaIndex | [Integrations](integrations.md) |
| Put it in front of a coding agent: Claude Code, Codex CLI, Aider, Continue or Cline | [Coding agents](coding-agents.md) |
| Check it yourself | [Leak benchmark](conformance/index.md) |
| Read a guide that does not need the product | [Articles](/articles) |
