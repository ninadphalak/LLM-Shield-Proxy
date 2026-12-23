---
slug: /proxy
title: LLM-Shield-Proxy quick start
sidebar_label: Quick start
sidebar_position: 1
description: LLM-Shield-Proxy is a self-hosted proxy for OpenAI-compatible LLM APIs. It replaces personal data and secrets before a request reaches the model provider and restores them in the streamed reply. Try it in a minute with no API key, with Docker or pip.
keywords: [PII redaction proxy, LLM privacy gateway, OpenAI-compatible proxy, self-hosted, streaming, data masking]
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# LLM-Shield-Proxy

LLM-Shield-Proxy is a self-hosted proxy for OpenAI-compatible LLM APIs. It replaces the
personal data and secrets it detects (emails, card numbers, SSNs, API keys and more) before a
request goes to the model provider, and puts the original values back into the streamed reply
before your application sees it. Your application changes only its `base_url` and the key it
sends.

Already running LiteLLM? The Shield is a built-in guardrail there:
[Running behind LiteLLM](features/litellm-integration.md).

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
  Please reply to jane.doe@example.com or call +1 415 555 0123. My card is 4111 1111 1111 1111 and the deploy key is AKIA...

The provider received:
  Please reply to millermary@example.org or call +1-826-657-3938. My card is 213107784089506 and the deploy key is AKIA...

Your app got back:
  The provider read: Please reply to jane.doe@example.com or call +1 415 555 0123. My card is 4111 1111 1111 1111 and the deploy key is AKIA...
```

The made-up values differ on each run. Below the three blocks it lists each type it replaced,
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

```bash
pip install llm-shield-proxy

UPSTREAM_BASE_URL=http://127.0.0.1:8765 UPSTREAM_API_KEY=unused VALID_VIRTUAL_KEYS=sk-demo llm-shield-proxy --port 4000 &

pii-leak-benchmark selfcheck --wait 60 --target-base-url http://127.0.0.1:4000/v1 --target-api-key sk-demo
```

Needs Python 3.11 or later. On Windows PowerShell, use the
[PowerShell version](conformance/ci.mdx).

### What you should see

```
  CLEAN

  No fixture value reached the upstream; required restore checks passed.

  Requests to capture: 3  |  correlated to this run: 3  |  uninspectable: 0

  Data types tested
    TYPE               RESULT        WHAT IT MEANS
    AWS_ACCESS_KEY_ID  contained     never reached the upstream in this run
    CREDIT_CARD        contained     never reached the upstream in this run
    EMAIL              contained     never reached the upstream in this run
    GITHUB_TOKEN       contained     never reached the upstream in this run
    SLACK_TOKEN        contained     never reached the upstream in this run
    SSN                contained     never reached the upstream in this run
```

The report goes on to list what it did not test. `NOT MEASURED` means the check got no
traffic from the proxy: make sure the proxy is still running, then run the last command
again. Stop the trial with `docker rm -f shield`, or `kill %1` for the pip one.

## Put it in front of your provider

The proxy needs two keys:

- `VALID_VIRTUAL_KEYS`: the keys your clients send to the proxy. Any other key gets a 401.
- A provider key, here `OPENAI_API_KEY`: what the proxy sends upstream. Your clients never
  hold it.

With Docker, remove the trial container first (`docker rm -f shield`). `-e OPENAI_API_KEY`
hands the new one the key that is already in your shell:

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-shield-demo \
  -e OPENAI_API_KEY \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

With pip:

<Tabs groupId="shell">
<TabItem value="bash" label="bash">

```bash
export VALID_VIRTUAL_KEYS=sk-shield-demo
export OPENAI_API_KEY=sk-your-openai-key
llm-shield-proxy --host 127.0.0.1 --port 8000
```

</TabItem>
<TabItem value="powershell" label="Windows PowerShell">

```powershell
$env:VALID_VIRTUAL_KEYS = "sk-shield-demo"
$env:OPENAI_API_KEY = "sk-your-openai-key"
.\shield-venv\Scripts\llm-shield-proxy --host 127.0.0.1 --port 8000
```

</TabItem>
</Tabs>

`sk-shield-demo` is a made-up client key. It is acceptable while the proxy listens on
`127.0.0.1` only, as it does above. Replace it before anything else can reach the port.

Then send a request from a second terminal. Your application changes two things, the base URL
and the key:

<Tabs groupId="shell">
<TabItem value="bash" label="bash">

```bash
curl -s http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer sk-shield-demo" -H "Content-Type: application/json" \
  -d '{"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Repeat exactly: my email is sarah@example.com"}]}'
```

</TabItem>
<TabItem value="powershell" label="Windows PowerShell">

```powershell
$body = @{
  model = "gpt-4o-mini"
  messages = @(@{ role = "user"; content = "Repeat exactly: my email is sarah@example.com" })
} | ConvertTo-Json -Depth 5
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/v1/chat/completions `
  -Headers @{ Authorization = "Bearer sk-shield-demo" } -ContentType "application/json" -Body $body
```

</TabItem>
</Tabs>

```python
from openai import OpenAI

client = OpenAI(api_key="sk-shield-demo", base_url="http://localhost:8000/v1")
```

The model received a made-up address, and the proxy put `sarah@example.com` back wherever
the reply repeated it. To see that the swap happened, ask the proxy what it redacted. The
line holds the type and the count, not the value:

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
| `Upstream provider API Key is missing` | `OPENAI_API_KEY` was not set in the shell that started the proxy. |
| `Upstream provider answered HTTP 401` | The provider rejected the provider key. |

For another provider, set `UPSTREAM_BASE_URL` and that provider's key:
[Deployment](deployment.md). For Claude Code and other coding agents, see
[Coding agents](coding-agents.md).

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
  people's data, such as documents found by a search: the end user can get back any value that
  stands in the system prompt.

More: [Values of a system prompt](features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-system-prompt).

Did this work first time? If not,
[tell me what was missing](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new?template=first-run-feedback.yml).

## How the pieces fit

| | What it is | Who uses it | Analogy |
| :--- | :--- | :--- | :--- |
| [The specification](conformance/specification-v1.md) | A written rulebook, with JSON schemas for the reports. No runtime code. | Anyone defining what "safe" means for streamed redaction | The safety standard |
| [`pii-leak-benchmark`](conformance/index.md) | An outside tester. It talks to a running gateway over HTTP, plays both the client and the model provider, and scores what leaked. | Auditors, researchers, and teams checking a gateway they run | The crash-test lab |
| [`chunk-invariance`](chunk-invariance.md) | A test library a developer adds to their own test suite: the output must not depend on how the stream is cut | Developers building streaming filters | The gauge on the factory line |
| LLM-Shield-Proxy | A working privacy gateway | Someone who needs a filter, or a gateway to compare against | A car built to the standard |

The proxy goes through the same lab as any other gateway: release
[1.7.1](https://github.com/ninadphalak/LLM-Shield-Proxy/releases/tag/v1.7.1) fixed two
streamed-response redaction cases in the proxy that new stream-shape tests exposed.
`pip install pii-leak-benchmark` and `pip install chunk-invariance` each install on their own,
without the proxy. `pip install llm-shield-proxy` also installs `pii-leak-benchmark`.

## Next steps

| You want to | Read |
| :--- | :--- |
| Run it in Docker or Kubernetes | [Deployment](deployment.md) |
| See which data types it finds | [Supported types](features/data-protection-pii-redaction/supported-pii-types.md) |
| Understand the design | [Architecture](architecture.md) |
| Know what it does not do | [Limitations](limitations.md) |
| Put it in front of LiteLLM, Open WebUI or LangChain | [Integrations](integrations.md) |
| Put it in front of a coding agent: Claude Code, Codex CLI, Aider, Continue or Cline | [Coding agents](coding-agents.md) |
| Check it yourself | [Leak benchmark](conformance/index.md) |
| Read a guide that does not need the product | [Articles](/articles) |
