# LLM-Shield-Proxy

[![Build Status](https://github.com/ninadphalak/LLM-Shield-Proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/ninadphalak/LLM-Shield-Proxy/actions/workflows/ci.yml)
[![PyPI: llm-shield-proxy](https://img.shields.io/pypi/v/llm-shield-proxy.svg?color=green&label=llm-shield-proxy)](https://pypi.org/project/llm-shield-proxy/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![Docs & Playground](https://img.shields.io/badge/docs-browser%20playground-00a878)](https://llmshieldproxy.com)

**Replace the personal data and secrets it detects before a request reaches your LLM provider.**

LLM-Shield-Proxy is a self-hosted, Apache 2.0 proxy for OpenAI-compatible APIs. It replaces the card
numbers, emails, phone numbers, SSNs, API keys and other secrets it detects with stand-ins before a
request leaves your network. It then puts the real values back into the reply, streamed or not,
before your application sees it. Your app changes only its `base_url` and the key it sends.
Detection is not complete: read [Know the limits](#know-the-limits) before you rely on it.

| | |
|---|---|
| **Footprint** | About 75-100 MiB of memory idle ([deployment guide](website/docs/deployment.md)); no ML model or GPU needed by default |
| **Detection** | [16 built-in types](website/docs/features/data-protection-pii-redaction/supported-pii-types.md) found by pattern, including keys and tokens, passwords, dates of birth and postal addresses; entropy-based secret detection; optional name detection; your own rules |
| **Streaming** | Restores values even when the provider splits a stand-in across stream events |
| **Failure mode** | Fails closed by default: if a request cannot be masked, it is not sent |
| **Data path** | Detection runs in your process. Out of the box the proxy calls only the provider; other outbound calls stay off until you configure them |
| **Works with** | OpenAI, Gemini, DeepSeek, Groq, Ollama and any OpenAI-compatible endpoint; built into [LiteLLM](https://docs.litellm.ai/docs/proxy/guardrails/llm_shield_proxy) as a guardrail |

---

## Quickstart (60 seconds, Docker, no API key)

This starts the proxy and sends it prompts full of synthetic emails, SSNs, card numbers and API
keys. The checker plays the model provider, so it sees exactly what would have left your network.
Nothing calls a real model.

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-shield-demo \
  -e UPSTREAM_BASE_URL=http://127.0.0.1:8765 \
  -e UPSTREAM_API_KEY=unused \
  ghcr.io/ninadphalak/llm-shield-proxy:latest

docker exec shield pii-leak-benchmark selfcheck --wait 60 \
  --target-base-url http://127.0.0.1:8000/v1 --target-api-key sk-shield-demo
```

Expected output:

```
  CLEAN

  No fixture value reached the upstream; required restore checks passed.
```

Clean up with `docker rm -f shield`.

No Docker? The same check with pip (Python 3.11 or later):

```bash
pip install llm-shield-proxy

UPSTREAM_BASE_URL=http://127.0.0.1:8765 UPSTREAM_API_KEY=unused VALID_VIRTUAL_KEYS=sk-demo llm-shield-proxy --port 4000 &

pii-leak-benchmark selfcheck --wait 60 --target-base-url http://127.0.0.1:4000/v1 --target-api-key sk-demo
```

Stop it with `kill %1`. Or run `llm-shield-proxy demo`, which prints what your app sent, what the
provider received, what your app got back, and the time the proxy added.

## Put it in front of your provider

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e OPENAI_API_KEY \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

```python
from openai import OpenAI

client = OpenAI(api_key="sk-my-client-key", base_url="http://localhost:8000/v1")  # the only change
reply = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Email the refund to sarah@example.com"}],
)
```

- `VALID_VIRTUAL_KEYS` lists the keys your clients send to the proxy. Any other key gets a 401.
- The provider key stays on the proxy, so clients never hold it.
- For another provider, set `UPSTREAM_BASE_URL` and `UPSTREAM_API_KEY`. All settings are in
  [`.env.example`](.env.example) and the [deployment guide](website/docs/deployment.md).
- **A value in your system prompt does not come back.** If the prompt says "write to help@acme.com",
  the customer is told a made-up address that looks real. List your own contact details in
  `REDACTION_ALLOW_VALUES`, or, when the prompt holds no other person's data, set
  `SYSTEM_PROMPT_VALUES=restore`. With `restore`, the end user can get back any value that stands in
  the system prompt. [What each one does](website/docs/features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-system-prompt).
- To confirm it is working, the log shows the type and count of what was replaced, never the value:
  `docker logs shield 2>&1 | grep -o '"entity_breakdown": {[^}]*}'`

To build the image from this checkout instead, `docker-compose.yml` sets both keys. Put your
OpenAI key in `OPENAI_API_KEY` first; without it, `docker compose` stops and names the missing
variable. The example script sends the client key `demo-key`:

```bash
export OPENAI_API_KEY=sk-your-openai-key
docker compose up -d
curl http://localhost:8000/healthz
pip install openai
python examples/demo.py
```

Stop it with `docker compose down` while `OPENAI_API_KEY` is still set.

**Already running LiteLLM 1.106.0 or later?** Add `guardrail: llm_shield_proxy` with
`mode: [pre_call, post_call]`. LiteLLM keeps its routing and the Shield masks and restores. See
[Running behind LiteLLM](website/docs/features/litellm-integration.md). An older LiteLLM does not
stop on that config. It logs one error line, `Skipping guardrail 'llm-shield': invalid
configuration, proxy is starting WITHOUT this guardrail: Unsupported guardrail: llm_shield_proxy`,
starts, and every request reaches the provider unredacted. Check that this line is absent from the startup log.

## Run Claude Code or Codex through it

One command starts the proxy on `127.0.0.1`, opens the agent through it in the same terminal, and
stops the proxy when the agent exits:

```bash
export ANTHROPIC_API_KEY=your-anthropic-key
llm-shield-proxy agent claude

export OPENAI_API_KEY=your-openai-key
llm-shield-proxy agent codex exec "fix the failing test"
```

The agent gets a client key made for the run, never your provider key. Arguments after the
agent's name go to the agent. [Coding agents](https://llmshieldproxy.com/docs/coding-agents) says
what the command sets and what works.

## Architecture

```mermaid
flowchart LR
    subgraph Net["Your network"]
        App["Your app, agent or RAG service<br/>(OpenAI SDK, LangChain, ...)"]
        GW["Optional: your AI gateway<br/>(LiteLLM, Kong, Envoy)"]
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

**Added time.** This repository does not publish a timing figure yet.
[LIMITATIONS.md](LIMITATIONS.md#performance-and-availability-are-environment-specific) says what a
published figure needs. To measure on your own hardware, run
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

What the benchmark found along the way:

- The first version of the test used three invalid values: an email at `.invalid`, the well-known
  invalid SSN `123-45-6789`, and a card number that fails the Luhn checksum. LLM-Shield-Proxy
  matched their shapes without checking validity, which gave it an unfair advantage over detectors
  that validate values. A LiteLLM and Presidio run exposed this. The affected result was not
  published. The three values were replaced with valid, reserved test values and all six
  configurations were run again. See the [fixture threat model](website/docs/conformance/fixture-threat-model.md).
- It found two streaming bugs in LLM-Shield-Proxy. The proxy created an OpenTelemetry span for every
  SSE event even when export was off, and it sent each event's blank terminator as a separate
  write. Both are fixed and covered by
  [`tests/test_streaming_write_efficiency.py`](tests/test_streaming_write_efficiency.py). The
  [run record](benchmarks/results/http-profile-llm-shield-proxy-working-tree.md) explains what changed.
- New stream-shape tests exposed two streamed-response redaction cases in the proxy. Release
  [1.7.1](https://github.com/ninadphalak/LLM-Shield-Proxy/releases/tag/v1.7.1) fixed them.

**Known limitation:** the test uses three fixed data formats. A small program written specifically
for those formats can pass without being a general PII detector. The values change on every run,
but the formats do not. Testing more formats caused two false failures in six trials. See the
[fixture threat model](website/docs/conformance/fixture-threat-model.md) for the measurements.

## How it relates to other tools

LLM-Shield-Proxy does one thing: reversible masking of personal data and secrets on the wire. It is
built to sit behind the gateway you already run. LiteLLM 1.106.0 and later call it as a built-in
guardrail (see above). Moving over from Presidio? See
[migration from Presidio](website/docs/migration-from-presidio.md). Coming from LLM Guard, which is
archived? See [coming from LLM Guard](website/docs/coming-from-llm-guard.md). The table above shows how
LiteLLM and Portkey handled the benchmark's test values in one unreplicated run each.

## Running it in production

- **Kubernetes:** [Helm chart](deploy/helm/llm-shield-proxy) and [deployment guide](website/docs/deployment.md).
- **More than one worker or replica:** set `REDIS_URL` so every instance shares the session vault.
  Without it, a reply handled by another instance keeps its stand-ins.
- **Failure mode:** `SHIELD_FAILURE_MODE=FAIL_CLOSED` is the default. Behind LiteLLM, a request is
  blocked if the Shield is unreachable.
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
- Passwords are found inside URLs (`scheme://user:password@host`) and after a label such as
  `DB_PASS=` or `password:` (`DETECT_LABELED_SECRETS`, on by default). A password in prose, such
  as "my password is hunter2", is not found.
- Dates of birth are found only after a label such as `DOB:` or `date of birth`. Postal addresses
  are found only in the street-address and post-office-box shapes listed in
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
