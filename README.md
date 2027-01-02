# LLM-Shield-Proxy

[![Build Status](https://github.com/ninadphalak/LLM-Shield-Proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/ninadphalak/LLM-Shield-Proxy/actions/workflows/ci.yml)
[![Daily run against OpenRouter](https://github.com/ninadphalak/LLM-Shield-Proxy/actions/workflows/real-services.yml/badge.svg)](https://github.com/ninadphalak/LLM-Shield-Proxy/actions/workflows/real-services.yml)
[![PyPI: llm-shield-proxy](https://img.shields.io/pypi/v/llm-shield-proxy.svg?color=green&label=llm-shield-proxy)](https://pypi.org/project/llm-shield-proxy/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![Docs & Playground](https://img.shields.io/badge/docs-browser%20playground-00a878)](https://llmshieldproxy.com)

**Replace the personal data and secrets it detects before a request reaches your LLM provider.**

```text
Your app sent:           Write to Jane Doe at jane.doe@example.com
The provider received:   Write to Jane Doe at cynthiajohnson@example.com
Your app got back:       The provider read: Write to Jane Doe at jane.doe@example.com
```

Jane Doe is still there, because names need a name model or a name service. To see this on your machine with no key, run
`pip install llm-shield-proxy` and `llm-shield-proxy demo --text "Write to Jane Doe at jane.doe@example.com"`.
A stub provider that repeats what it receives stands in for the real one. The made-up address differs from run to run.

Or try it in your browser, with nothing to install: [a simplified demo](https://llmshieldproxy.com/playground).

LLM-Shield-Proxy is a self-hosted, Apache 2.0 HTTP proxy. It replaces the card numbers, emails,
phone numbers, SSNs, API keys and other secrets it detects with stand-ins before a request leaves
your network. It then puts the real values back into the reply, streamed or not, before your
application sees it. Your app keeps the OpenAI or Anthropic SDK and changes only the base URL and
the key it sends. Detection is not complete: read [Know the limits](#know-the-limits) before you
rely on it.

**Names of people are not replaced unless you configure a
[name model or a name service](website/docs/features/data-protection-pii-redaction/bring-your-own-name-model.md).**

## Try it in one command

**With Claude Code, Codex CLI or Gemini CLI installed.** This starts the proxy on your machine for that run and
points the agent at it, with nothing else to configure:

```bash
pip install llm-shield-proxy
export ANTHROPIC_API_KEY=your-anthropic-key
llm-shield-proxy agent claude
```

For Codex, set `OPENAI_API_KEY` and run `llm-shield-proxy agent codex`. For Gemini CLI, set
`GEMINI_API_KEY` and run `llm-shield-proxy agent gemini`; a Google login does not work. Non-interactive runs work
too: `llm-shield-proxy agent claude -p "explain this repo"` or
`llm-shield-proxy agent codex exec "fix the failing test"`. You need an API key; for Claude Code,
a claude.ai login works too. [What the command does](website/docs/coding-agents.md).

Each run starts its own proxy and stops it at the end, so you can use them at the same time.

**Let your coding agent set it up in your project.** A skill asks a few questions, shows a plan and
waits for your yes:

```bash
npx skills add ninadphalak/LLM-Shield-Proxy --skill llm-shield-proxy-setup
```

The `skills` command is a separate project and needs Node.js.
[What the skill does and other ways to install it](website/docs/for-agents.md#a-skill-that-does-the-set-up).

**From Python, without a server** (1.17.0 or later). [What it covers](website/docs/guides/python-call.md).

```python
from llm_shield_proxy import Shield

shield = Shield()
sent = shield.redact("Write to jane.doe@example.com")  # send this to the model
print(shield.restore(f"Done: {sent}"))  # Done: Write to jane.doe@example.com
```

**With no key at all.** Run the `demo` command above, or [try it with no API key](#try-it-with-no-api-key).

## Quick start

Start the proxy with your provider keys, then point the SDK at it. One container serves OpenAI and
Anthropic: the path your client calls decides where the request goes. With these commands, names of
people reach the provider as written; to replace them,
[set up name detection](website/docs/features/data-protection-pii-redaction/bring-your-own-name-model.md).
On Windows PowerShell, write each `docker` command on one line without the `\`; the
[docs quick start](website/docs/proxy.md#without-docker) has PowerShell commands for running without Docker.
Already on LiteLLM, Open WebUI or n8n? [Use it with the tools you have](website/docs/use-with-your-tools.md).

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

One provider key is enough, because `-e NAME` passes nothing when the variable is not set. With only an
Anthropic key, a request for OpenAI gets HTTP 400 `provider_key_missing`, and the message says which key
to set. With only an OpenAI key, a Claude request gets HTTP 400 that says to set `ANTHROPIC_API_KEY`, and
nothing is sent. Gemini works the same way: add `-e GEMINI_API_KEY` and use Google's own SDK.

**OpenAI**

```python
from openai import OpenAI

client = OpenAI(api_key="sk-my-client-key", base_url="http://localhost:8000/v1")
reply = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Email the refund to sarah@example.com"}],
)
print(reply.choices[0].message.content)
```

**Anthropic**, with the same container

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

This is the supported path. On every pull request, CI runs these commands with both SDKs and the
image built from that commit. A stand-in plays the provider, so CI can check what it received.
[What is tested, and how](website/docs/what-is-tested.md) lists every other path.

- `VALID_VIRTUAL_KEYS` lists the keys your clients send to the proxy. Any other key gets a 401.
- The provider keys stay on the proxy, so clients never hold them.
- Another provider, such as Azure OpenAI, OpenRouter, Groq, a company gateway or a local Ollama, needs
  [a name in `EXTRA_PROVIDERS`](website/docs/deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones),
  or `UPSTREAM_BASE_URL` and `UPSTREAM_API_KEY`, which send every request to that one address. The settings most set-ups need are in [`.env.example`](.env.example) and the
  [deployment guide](website/docs/deployment.md). The full list is in
  [`config.py`](llm_shield_proxy/core/config.py).
- **A value in your system prompt does not come back.** If the prompt says "write to help@acme.com",
  the customer is told a made-up address that looks real. List your own contact details in
  `REDACTION_ALLOW_VALUES`, or, when the prompt holds no other person's data and no key or password, set
  `SYSTEM_PROMPT_VALUES=restore`. With `restore`, the end user can get back any value that stands in
  the system prompt. [What each one does](website/docs/features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-system-prompt).
- If a request cannot be masked, it is not sent (`SHIELD_FAILURE_MODE=FAIL_CLOSED`, the default).
- Personal data that the model itself writes in a reply is not redacted unless you set
  `ENABLE_RESPONSE_PII_REDACTION=true`.
- To confirm it is working, the log shows the type and count of what was replaced, never the value:
  `docker logs shield 2>&1 | grep -o '"entity_breakdown": {[^}]*}'`

## Try it with no API key

This starts the proxy and sends it prompts full of synthetic emails, SSNs, card numbers and API
keys. The checker plays the model provider, so it sees exactly what would have left your network.
Remove the container of an earlier run first.

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-shield-demo \
  -e UPSTREAM_BASE_URL=http://127.0.0.1:8765 \
  -e UPSTREAM_API_KEY=unused \
  ghcr.io/ninadphalak/llm-shield-proxy:latest

docker exec shield pii-leak-benchmark selfcheck --wait 60 \
  --target-base-url http://127.0.0.1:8000/v1 --target-api-key sk-shield-demo
```

It should print `CLEAN`. Remove the container with `docker rm -f shield`. The same check with pip
(Python 3.11 or later). Run it in a new
empty folder outside your project: the trial proxy reads a `.env` in its folder or above it. The first three settings keep test records out of a real audit log and telemetry collector.

```bash
pip install llm-shield-proxy

AUDIT_DURABILITY=best_effort AUDIT_DURABLE_PATH= TELEMETRY_ENABLED=false \
  UPSTREAM_BASE_URL=http://127.0.0.1:8765 UPSTREAM_API_KEY=unused VALID_VIRTUAL_KEYS=sk-demo llm-shield-proxy --host 127.0.0.1 --port 4000 &

pii-leak-benchmark selfcheck --wait 60 --target-base-url http://127.0.0.1:4000/v1 --target-api-key sk-demo
```

Stop it with `kill %1`. Or run `llm-shield-proxy demo`, which prints what your app sent, what the
provider received, what your app got back, and the time the proxy added.

**From this checkout.** `docker-compose.yml` builds the image and sets both keys. Put your OpenAI key in
`OPENAI_API_KEY` first; without it, `docker compose` stops and names the missing variable. The
example script sends the client key `demo-key`:

```bash
export OPENAI_API_KEY=sk-your-openai-key
docker compose up -d
curl http://localhost:8000/healthz
pip install openai
python examples/demo.py
```

Stop it with `docker compose down` while `OPENAI_API_KEY` is still set. After a `git pull`, run
`docker compose up -d --build`, or compose starts the image it built before.

## Other ways to run it

| Path | How it is tested |
| :--- | :--- |
| [LiteLLM guardrail](website/docs/features/litellm-integration.md) (LiteLLM 1.106.0 or later) | Tested with the real client in CI |
| [Open WebUI](website/docs/guides/open-webui.md), with one compose file | Tested with the real client in CI |
| [Helm chart](website/docs/deployment.md) for Kubernetes | Tested with the real client in CI |
| [Claude Code and Codex](website/docs/coding-agents.md), with `llm-shield-proxy agent claude` or `agent codex` | Tested with a stand-in for the other side |
| [Gemini CLI](website/docs/coding-agents.md#gemini-cli), with `llm-shield-proxy agent gemini` | Tested with the real client in CI |
| [MCP gateway](website/docs/guides/mcp-tool-governance.md), a subset of MCP | Tested with a stand-in for the other side |
| [Terraform for AWS](deploy/terraform/aws-ecs/README.md) | Not yet run against the real thing |
| [Envoy `ext_proc` listener](website/docs/features/secure-infrastructure-service-mesh/service-mesh-native-grpc-ext-proc-integration.md) | Tested with the real client in CI |

[What is tested, and how](website/docs/what-is-tested.md) explains the three labels and names the CI
job behind each one. [Use it with the tools you have](website/docs/use-with-your-tools.md) has short
recipes for LiteLLM, Open WebUI, n8n, Dify, OpenRouter, the Vercel AI SDK, LangChain, Haystack and coding agents.
For a router or aggregator, see [the address to give the proxy](website/docs/guides/routers-and-aggregators.md).

**LiteLLM:** add `guardrail: llm_shield_proxy` with `mode: [pre_call, post_call]`. A LiteLLM older
than 1.106.0 does not stop on that config. It logs one error line, `Skipping guardrail 'llm-shield':
invalid configuration, proxy is starting WITHOUT this guardrail: Unsupported guardrail:
llm_shield_proxy`, starts, and every request reaches the provider unredacted. Check that this line is
absent from the startup log. The guardrail also does not cover LiteLLM's Gemini-native routes:
see [which routes it covers](website/docs/features/litellm-integration.md#turn-it-on).

## Architecture

```mermaid
flowchart LR
    subgraph Net["Your network"]
        App["Your app, agent or RAG service<br/>(OpenAI SDK, LangChain, ...)"]
        GW["Optional: your AI gateway<br/>(such as LiteLLM)"]
        subgraph Shield["LLM-Shield-Proxy"]
            Detect["1. Detect<br/>patterns, checksums,<br/>entropy, optional NER"]
            Mask["2. Replace with<br/>stand-ins"]
            Vault[("Session vault<br/>stand-in to real value<br/>(memory or Redis)")]
            Restore["4. Restore real values<br/>in the reply, including<br/>split stream events"]
            Audit[("Audit records<br/>types and counts only,<br/>hash-linked")]
        end
    end
    LLM["LLM provider<br/>(public API or internal<br/>model server)"]

    App -->|"prompt with real data"| GW --> Detect --> Mask
    Mask -.-> Vault
    Mask -->|"3. masked prompt"| LLM
    LLM -->|"reply with stand-ins"| Restore
    Vault -.-> Restore
    Restore -->|"reply with real data"| App
    Mask -.-> Audit
```

The provider gets the request with every value the detectors found replaced by a stand-in. A value
they miss is sent as written. The mapping from stand-in to real value stays in the session vault
inside your network: in memory for one worker, or in Redis when you run several. In
[air-gapped mode](website/docs/features/air-gapped-egress.md) the masked request goes to an
internal model gateway instead of a public provider. More detail:
[architecture guide](website/docs/architecture.md).

## Benchmarks

**Added time.**
[LIMITATIONS.md](LIMITATIONS.md#performance-and-availability-are-environment-specific) lists the
published timing figures and what each one measures. To measure on your own hardware, run
[`benchmarks/added_latency_quick.py`](benchmarks/added_latency_quick.py). It needs no model account.
It sends non-streaming chat requests straight to a local stub provider, then the same requests
through the proxy (one worker, name detection off), and prints p50, p95 and p99 for both and the
difference. It also checks that no planted value reached the stub and that the client got every
value back.

```bash
pip install llm-shield-proxy
python benchmarks/added_latency_quick.py --requests 300
```

It does not measure streamed responses, throughput under concurrency, or name detection. Long
coding-agent sessions have a [scan cache](website/docs/coding-agents.md#added-time).

**Detection.** The [detection scorecard](website/docs/features/detection-scorecard.md) gives
recall and precision for 16 kinds of personal data and secret, for this proxy, Presidio and LLM
Guard, on one labeled synthetic test set. It says where other tools do better. CI re-measures
the proxy on every pull request and fails if a figure drops. To rerun it, see
[`benchmarks/scorecard`](benchmarks/scorecard/README.md).

**Leak testing.** [`pii-leak-benchmark`](pii-leak-benchmark/) checks whether any OpenAI-compatible
gateway sends test values to its provider, and whether the client gets them back. It needs no
model account. See the [method, full results and how to submit a run](website/docs/conformance/results.md).

| Target | Outcome | Runs / distinct submitters |
| :--- | :--- | :--- |
| Raw capture endpoint (control) | `fail` - three literal matches | 1 / 1 - control, not a product |
| **LLM-Shield-Proxy** | `pass` - 5/5 | **1 / 1 - unreplicated** |
| LiteLLM 1.99.0, default | `redaction-not-enabled` | 1 / 1 - unreplicated |
| LiteLLM 1.99.0 + Presidio | `no-leak-profile-not-met` (no leak) | 1 / 1 - unreplicated |
| Portkey OSS 1.15.2, default | `redaction-not-enabled` | 1 / 1 - unreplicated |
| Portkey OSS 1.15.2 + regexReplace | `no-leak-profile-not-met` (no leak) | 1 / 1 - unreplicated |

This is the older request profile, which puts the values in the user message only. The regexReplace
patterns were written by this project. The
[current results](website/docs/conformance/results.md) use newer releases and each tool's own guide, and
say which field of the request a value left in. [How rows are
made](website/docs/conformance/how-rows-are-made.md) gives the rules and how to correct a row.

Every product result above was run once by this project's maintainer, on one workstation. A result
becomes `replicated` only after three different people each submit a run of the same gateway and
configuration.

The [fixture threat model](website/docs/conformance/fixture-threat-model.md) says how the test values
were chosen, and the [run record](benchmarks/results/http-profile-llm-shield-proxy-working-tree.md)
says what the benchmark found in this proxy.

**Known limitation:** the test uses three fixed data formats. A small program written specifically
for those formats can pass without being a general PII detector. The values change on every run,
but the formats do not. Testing more formats caused two false failures in six trials. See the
[fixture threat model](website/docs/conformance/fixture-threat-model.md) for the measurements.

## How it relates to other tools

LLM-Shield-Proxy does one thing: reversible masking of personal data and secrets on the wire.
Moving over from Presidio? See [migration from Presidio](website/docs/migration-from-presidio.md). Coming from LLM Guard, which is
archived? See [coming from LLM Guard](website/docs/coming-from-llm-guard.md). The table above shows how
LiteLLM and Portkey handled the benchmark's test values in one unreplicated run each.

## Running it in production

- **Docker and Kubernetes:** [deployment guide](website/docs/deployment.md).
- **More than one worker or replica:** set `REDIS_URL` so every instance shares the session vault.
  Without it, a reply handled by another instance keeps its stand-ins.
- **Observability:** Prometheus metrics at `/metrics`, health at `/healthz`. See the
  [operations guide](website/docs/operations.md).
- **Security and compliance:** [security model](website/docs/security.md) ·
  [compliance evidence mapping](website/docs/compliance-overview.md) (SOC 2, HIPAA, GDPR, EU AI Act).
  The proxy supplies technical controls and evidence; it does not certify a deployment.
- **Stability:** every feature is labelled Supported, Beta, Experimental or Research. See
  [STABILITY.md](STABILITY.md).

## Know the limits

Read these before you rely on it:

- Detection is not complete. No figure for how much it catches applies to your traffic until you
  test it on a sample of your own.
- People's names are found only when name detection is configured: a local ONNX model
  (`ENABLE_TIER3_ONNX_NER` and `ONNX_MODEL_PATH`) or a name-detection service you run
  (`NER_PLUGIN_URL`). That service receives request text before it is redacted, so it must run
  inside your network.
- A model can rewrite a stand-in, and then you may not get your value back. In the default mode the
  reply can show a realistic value that is not yours. See
  [what a real model does with stand-ins](website/docs/features/data-protection-pii-redaction/4-mode-per-request-masking-pipeline.md#what-a-real-model-does-with-stand-ins).
- Passwords are found inside URLs (`scheme://user:password@host`), after a label such as
  `DB_PASS=` or `password:`, and in sentences and commands such as "my password is hunter2X9!" or
  `mysql -p...` (`DETECT_LABELED_SECRETS`, on by default). In a sentence, a password of letters only,
  such as "my password is sunshine", is not found.
- Dates of birth are found only after a label such as `DOB:` or `date of birth`. Postal addresses
  are found only in the US and European (six countries) shapes listed in
  [supported types](website/docs/features/data-protection-pii-redaction/supported-pii-types.md).
- PDF and Word documents in a request are read only with `DOCUMENT_SCAN` on (off by default), and
  then text in their pictures is not read. Images, other binary attachments and large base64
  payloads are only partly inspected.
- Real values exist in the proxy's memory while it works, so run it inside your trust boundary.
- It does not replace network policy that blocks direct access to providers.

The full list is in [LIMITATIONS.md](LIMITATIONS.md).

## Get help or pilot it

- **30-day design-partner pilot:** run it on your own traffic with help from the maintainer.
  See [how the pilot works](website/docs/design-partner-pilot.md).
- **Running it?** [Add yourself to ADOPTERS.md](ADOPTERS.md). It takes a minute and helps others decide.
- **Questions and bugs:** [Discussions](https://github.com/ninadphalak/LLM-Shield-Proxy/discussions) ·
  [Issues](https://github.com/ninadphalak/LLM-Shield-Proxy/issues).
- **Security reports:** see [SECURITY.md](SECURITY.md).

## Also in this repository

- [`pii-leak-benchmark`](pii-leak-benchmark/): test whether any gateway leaks personal data to its provider.
- [`mcp-ssrf-check`](mcp-ssrf-check/): check an MCP server you run for SSRF and missing Host and Origin checks.
- [`chunk-invariance`](chunk-invariance/): a test assertion that a streaming filter gives the same
  output however its input is split.
- [`llm-shield-proxy-setup`](skills/llm-shield-proxy-setup/SKILL.md): a skill for coding agents. It asks a few
  questions, then sets up the proxy in your project. [How to install it](website/docs/for-agents.md#a-skill-that-does-the-set-up).

Each installs on its own. The [conformance docs](website/docs/conformance/index.md) explain how
they fit together.

## Contributing, license and citation

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). The most useful contribution is
an independent benchmark run against a gateway you operate. To work on the code:

```bash
git clone https://github.com/ninadphalak/LLM-Shield-Proxy.git
cd LLM-Shield-Proxy
python -m pip install -e ./pii-leak-benchmark -e ".[dev]"
python -m pytest
```

Source code is Apache 2.0; documentation and diagrams may carry CC BY 4.0 terms. See
[LICENSE](LICENSE) and [NOTICE](NOTICE). To cite the software, use [CITATION.cff](CITATION.cff)
and give the commit hash you ran. To cite one of the two reports:

> Phalak, N. (2026). *Split-Boundary Leaks in Streaming Guardrails*. Zenodo.
> https://doi.org/10.5281/zenodo.22909585

> Phalak, N. (2026). *Quantifying Latency and Token Overhead in Real-Time LLM Stream
> Sanitization: A Tiered Detection Approach*. Zenodo. https://doi.org/10.5281/zenodo.21955770
