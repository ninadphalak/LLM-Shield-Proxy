# LLM-Shield-Proxy

[![Build Status](https://github.com/ninadphalak/LLM-Shield-Proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/ninadphalak/LLM-Shield-Proxy/actions/workflows/ci.yml)
[![PyPI: llm-shield-proxy](https://img.shields.io/pypi/v/llm-shield-proxy.svg?color=green&label=llm-shield-proxy)](https://pypi.org/project/llm-shield-proxy/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![Docs & Playground](https://img.shields.io/badge/docs-browser%20playground-00a878)](https://llmshieldproxy.com)

**Stop personal data and secrets from reaching your LLM provider, without changing your app.**

LLM-Shield-Proxy is a self-hosted, Apache 2.0 proxy for OpenAI-compatible APIs. It replaces card
numbers, emails, phone numbers, SSNs, API keys and other secrets with realistic stand-ins before a
request leaves your network, then puts the real values back into the reply, streamed or not, before
your application sees it. Your app changes one line: its `base_url`.

| | |
|---|---|
| **Added latency** | ~7 to 9 ms at p50, 8 to 14 ms at p99 per request ([how we measured](#benchmarks)) |
| **Footprint** | ~92 MB memory per worker; no ML model or GPU needed by default |
| **Detection** | [11 built-in types](website/docs/features/data-protection-pii-redaction/supported-pii-types.md) validated by pattern and checksum, entropy-based secret detection, optional on-prem NER for names, your own rules |
| **Streaming** | Restores values even when the provider splits a stand-in across stream events |
| **Failure mode** | Fails closed by default: if a request cannot be masked, it is not sent |
| **Data path** | Detection runs in your process. Nothing else leaves your network unless you turn it on |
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
[Running behind LiteLLM](website/docs/features/litellm-integration.md); an older LiteLLM starts
without the guardrail and logs one error line, so check for it.

## Architecture

```mermaid
flowchart LR
    subgraph Net["Your network"]
        App["Your app, agent or RAG service<br/>(OpenAI SDK, LangChain, ...)"]
        GW["Optional: your AI gateway<br/>(LiteLLM, Kong, Envoy)"]
        subgraph Shield["LLM-Shield-Proxy"]
            Detect["1. Detect<br/>patterns, checksums,<br/>entropy, optional NER"]
            Mask["2. Replace with<br/>realistic stand-ins"]
            Vault[("Session vault<br/>stand-in to real value<br/>(memory or Redis)")]
            Restore["4. Restore real values<br/>in the reply, including<br/>split stream events"]
            Audit[("Audit records<br/>types and counts only,<br/>hash-linked")]
        end
    end
    LLM["LLM provider<br/>(public API or internal<br/>model server)"]

    App -->|"prompt with real data"| GW --> Detect --> Mask
    Mask -.-> Vault
    Mask -->|"3. masked prompt only"| LLM
    LLM -->|"reply with stand-ins"| Restore
    Vault -.-> Restore
    Restore -->|"reply with real data"| App
    Mask -.-> Audit
```

The provider only ever sees stand-ins. The mapping from stand-in to real value stays in the session
vault inside your network: in memory for one worker, or in Redis when you run several. In
[air-gapped mode](website/docs/features/air-gapped-egress.md) the masked request goes to an
internal model gateway instead of a public provider. More detail:
[architecture guide](website/docs/architecture.md).

## Benchmarks

**Added latency.** Measured with [`benchmarks/added_latency_quick.py`](benchmarks/added_latency_quick.py),
which needs no model account. Each run sends 300 non-streaming chat requests (after 20 warm-ups)
straight to a local stub provider, then the same 300 through the proxy, and reports the
difference. The prompt is 580 bytes and holds 20 sensitive values (card numbers, emails, phone
numbers, SSNs and AWS keys). Release 1.12.0, one proxy worker, NER off, Python 3.13, a shared
4-vCPU Linux cloud container. Range over four runs:

| Time added by the proxy | p50 | p95 | p99 |
|---|---|---|---|
| Fastest run | 6.6 ms | 7.8 ms | 8.4 ms |
| Slowest run | 9.0 ms | 12.6 ms | 14.1 ms |

In every run, none of the 20 values reached the stub provider and the client got all of them back.
On the same machine, `llm-shield-proxy demo` reported medians from 4.1 to 8.0 ms over five requests each. For scale, a hosted model
usually takes hundreds of milliseconds to send its first token.

Run it on your own hardware:

```bash
pip install llm-shield-proxy
python benchmarks/added_latency_quick.py --requests 300
```

Not measured and published yet: streamed responses, throughput under concurrency, and latency with
the NER model on. For long coding-agent sessions, the
[scan cache](website/docs/coding-agents.md#added-time) cut the per-turn cost of a 200-message
history from 113 ms to 23 ms.

**Leak testing.** [`pii-leak-benchmark`](pii-leak-benchmark/) checks whether any OpenAI-compatible
gateway sends test values to its provider, and whether the client gets them back. It needs no
model account. See the [method, full results and how to submit a run](website/docs/conformance/results.md).
Every published product result so far was run once by this project's maintainer and is marked
unreplicated until three independent people repeat it.

## Why LLM-Shield-Proxy vs. alternatives

These tools solve different problems and often work together. LLM-Shield-Proxy does one thing,
reversible masking of personal data and secrets on the wire, and is built to sit behind the gateway
you already run.

| | LLM-Shield-Proxy | Microsoft Presidio | Portkey Gateway | NVIDIA NeMo Guardrails |
|---|---|---|---|---|
| **What it is** | Drop-in proxy for PII and secrets | Python PII detection library | Full AI gateway (routing, caching, observability) | Framework for programmable rails (topics, jailbreaks, PII) |
| **How you adopt it** | Change `base_url`, or turn on the LiteLLM guardrail | Write integration code | Point clients at the gateway | Wrap the app in a rails config |
| **Puts real values back in the reply** | Yes, streamed and non-streamed | Only if you build the decrypt step | No, redaction is one-way | Not documented |
| **Values split across stream events** | Handled | Out of scope | Not documented | Not documented |
| **Catches people's names** | With optional NER (off by default) | Yes, by default (spaCy) | Depends on the partner guardrail | Depends on the engine (Presidio, GLiNER, Private AI) |
| **Added latency** | ~7 to 9 ms p50 (measured above) | Not measured here; NER-based | Depends on the guardrail provider | Not measured here; LLM-based rails add model calls |
| **Needs a model download** | No | Yes (spaCy model) | No (guardrails often hosted) | Depends on the engine |
| **Audit evidence** | Hash-linked records, signed receipts | None built in | Logs and observability | Logs |
| **License** | Apache 2.0 | MIT | MIT (OSS gateway) | Apache 2.0 |

- **Choose LLM-Shield-Proxy** when your app needs the real values in the answer, you stream
  responses, and you want masking without a model or a new gateway.
- **Choose Presidio** when you need the broadest free-text and name detection and will write the
  integration yourself. Moving over? See [migration from Presidio](website/docs/migration-from-presidio.md).
- **Choose Portkey or LiteLLM** for routing, fallbacks and cost controls, and run the Shield behind them.
- **Choose NeMo Guardrails** for conversational and topical rails, and use the Shield for the data layer.

Facts about other projects come from their public documentation as of December 2026. If something
here is wrong or out of date, please open an issue or a pull request.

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
- People's names are caught only when the optional NER model is configured (`ONNX_MODEL_PATH`).
- Passwords are caught only inside URLs (`scheme://user:password@host`), not after a label such as
  `password: X`.
- Images, binary attachments and large base64 payloads are only partly inspected.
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
[LICENSE](LICENSE) and [NOTICE](NOTICE). To cite the architecture or benchmark method, use
[CITATION.cff](CITATION.cff):

> Phalak, N. (2026). *Quantifying Latency and Token Overhead in Real-Time LLM Stream
> Sanitization: A Tiered Detection Approach*. https://doi.org/10.5281/zenodo.21955770
