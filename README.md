# LLM-Shield-Proxy

**A proxy you run yourself that keeps emails, card numbers, API keys and other personal data out of the requests you send to an LLM provider, and puts the real values back in the reply.**

[![PyPI: llm-shield-proxy](https://img.shields.io/pypi/v/llm-shield-proxy.svg?color=green&label=llm-shield-proxy)](https://pypi.org/project/llm-shield-proxy/) [![Build Status](https://github.com/ninadphalak/LLM-Shield-Proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/ninadphalak/LLM-Shield-Proxy/actions/workflows/ci.yml) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LICENSE) [![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)

```text
Your app sent:          Refund jane.doe@example.com on card 4111 1111 1111 1111.
The provider received:  Refund allisoncristian@example.org on card 4093851140305760.
Your app got back:      Refund jane.doe@example.com on card 4111 1111 1111 1111.
```

It works with OpenAI-compatible APIs, streamed or not. Detection runs inside the proxy and needs no GPU. If detection fails on a request, that request is not sent.

## Try it in one minute, with no API key

```bash
pip install llm-shield-proxy
llm-shield-proxy demo
```

The demo sends one request through the proxy to a stand-in for the provider on your machine. It prints what was sent, what the provider received and what came back for a sample text, and the time the proxy added. Use your own text with `demo --text "..."`. No Python? Type a prompt in the [browser playground](https://llmshieldproxy.com/playground).

## Already on LiteLLM?

It is a built-in guardrail in LiteLLM 1.106.0 and later. Start the proxy, then add this to LiteLLM's `config.yaml`:

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 -e VALID_VIRTUAL_KEYS=sk-shield-demo ghcr.io/ninadphalak/llm-shield-proxy:latest
export LLM_SHIELD_PROXY_API_KEY=sk-shield-demo   # in the shell that starts LiteLLM
```

```yaml
guardrails:
  - guardrail_name: llm-shield
    litellm_params:
      guardrail: llm_shield_proxy
      mode: [pre_call, post_call]
      default_on: true
      api_base: http://localhost:8000
      api_key: os.environ/LLM_SHIELD_PROXY_API_KEY
```

**Check your LiteLLM version first.** An older LiteLLM starts without the guardrail and sends every request unredacted. The [LiteLLM guide](https://llmshieldproxy.com/docs/features/litellm-integration) shows how to check that it is on.

Not on LiteLLM? [Put the proxy in front of your provider](#put-it-in-front-of-your-provider): your app changes only its `base_url` and key.

## What it catches, and what it does not

- **Caught by default:** emails, phone numbers, card numbers, US Social Security numbers, IBANs, IP addresses, API keys and tokens, private keys, and passwords in a URL or after a label such as `DB_PASS=`. [All 16 types](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/supported-pii-types).
- **Not caught by default:** people's names. They need a [name model or service you run](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/bring-your-own-name-model). Passwords in ordinary prose and text inside images are not caught.
- **Measured:** on this project's synthetic test set, the default settings found 88.8% of 1,145 values. Names are 104 of the 128 missed. With a name model on, it found 97.9%. [The scorecard](https://llmshieldproxy.com/docs/features/detection-scorecard) has the figure for each type, beside Presidio and LLM Guard. Your traffic will differ, so test a sample of it.

**More:** [production setup](https://llmshieldproxy.com/docs/deployment) (Docker, Helm, Terraform) · [limits](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LIMITATIONS.md) · [security review answers](https://llmshieldproxy.com/docs/compliance/security-review) · [releases](https://github.com/ninadphalak/LLM-Shield-Proxy/releases) · [report a vulnerability](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/SECURITY.md) · [ask a question](https://github.com/ninadphalak/LLM-Shield-Proxy/discussions)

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
  [`.env.example`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.env.example) and the [deployment guide](https://llmshieldproxy.com/docs/deployment).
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

## Run a leak check

No API key needed. With Docker, this starts the proxy and sends it prompts full of synthetic emails, SSNs, card numbers and API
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

UPSTREAM_BASE_URL=http://127.0.0.1:8765 UPSTREAM_API_KEY=unused VALID_VIRTUAL_KEYS=sk-demo llm-shield-proxy --host 127.0.0.1 --port 4000 &

pii-leak-benchmark selfcheck --wait 60 --target-base-url http://127.0.0.1:4000/v1 --target-api-key sk-demo
```

Stop it with `kill %1`.

## Architecture

The proxy runs inside your network and keeps the stand-in to real value mapping there. The
[architecture guide](https://llmshieldproxy.com/docs/architecture) has the diagram and each stage.

## Benchmarks

The [detection scorecard](https://llmshieldproxy.com/docs/features/detection-scorecard) gives recall and precision
for this proxy, Presidio and LLM Guard on one labeled synthetic test set, and says where other
tools do better. [`pii-leak-benchmark`](https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/pii-leak-benchmark) checks whether any OpenAI-compatible
gateway sends test values to its provider; see the
[method and results](https://llmshieldproxy.com/docs/conformance/results).

To measure added latency on your own hardware, run
[`benchmarks/added_latency_quick.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/added_latency_quick.py).

## How it relates to other tools

LLM-Shield-Proxy does one thing: reversible masking of personal data and secrets on the wire. It is
built to sit behind the gateway you already run. LiteLLM 1.106.0 and later call it as a built-in
[guardrail](#already-on-litellm). Moving over from Presidio? See
[migration from Presidio](https://llmshieldproxy.com/docs/migration-from-presidio). Coming from LLM Guard, which is
archived? See [coming from LLM Guard](https://llmshieldproxy.com/docs/coming-from-llm-guard). The
[results page](https://llmshieldproxy.com/docs/conformance/results#http-profile-runs) shows how LiteLLM and Portkey
handled the benchmark's test values in one unreplicated run each.

## Running it in production

- **Footprint:** about 75-100 MiB of memory idle ([deployment guide](https://llmshieldproxy.com/docs/deployment)). No
  ML model or GPU is needed by default.
- **Data path:** detection runs in the proxy's process. Out of the box the proxy calls only the
  provider; other outbound calls stay off until you configure them.
- **Kubernetes:** [Helm chart](https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/deploy/helm/llm-shield-proxy) and [deployment guide](https://llmshieldproxy.com/docs/deployment).
- **More than one worker or replica:** set `REDIS_URL` so every instance shares the session vault.
  Without it, a reply handled by another instance keeps its stand-ins.
- **Failure mode:** `SHIELD_FAILURE_MODE=FAIL_CLOSED` is the default. Behind LiteLLM, a request is
  blocked if the Shield is unreachable.
- **Observability:** Prometheus metrics at `/metrics`, health at `/healthz`. See the
  [operations guide](https://llmshieldproxy.com/docs/operations).
- **Security and compliance:** [security model](https://llmshieldproxy.com/docs/security) ·
  [compliance evidence mapping](https://llmshieldproxy.com/docs/compliance-overview) (SOC 2, HIPAA, GDPR, EU AI Act).
  The proxy supplies technical controls and evidence; it does not certify a deployment.
- **Stability:** every feature is labelled Supported, Beta, Experimental or Research. See
  [STABILITY.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/STABILITY.md).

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
  [supported types](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/supported-pii-types).
- PDF and Word documents in a request are read only with `DOCUMENT_SCAN` on (off by default), and
  then text in their pictures is not read. Images, other binary attachments and large base64
  payloads are only partly inspected.
- Real values exist in the proxy's memory while it works, so run it inside your trust boundary.
- It does not replace network policy that blocks direct access to providers.

The full list is in [LIMITATIONS.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LIMITATIONS.md).

## Get help or pilot it

- **30-day design-partner pilot:** run it on your own traffic with help from the maintainer.
  See [how the pilot works](https://llmshieldproxy.com/docs/design-partner-pilot).
- **Questions and bugs:** [Discussions](https://github.com/ninadphalak/LLM-Shield-Proxy/discussions) ·
  [Issues](https://github.com/ninadphalak/LLM-Shield-Proxy/issues).
- **Security reports:** see [SECURITY.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/SECURITY.md).

## Also in this repository

- [`pii-leak-benchmark`](https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/pii-leak-benchmark): test whether any gateway leaks personal data to its provider.
- [`mcp-ssrf-check`](https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/mcp-ssrf-check): check an MCP server you run for SSRF and missing Host and Origin checks.
- [`chunk-invariance`](https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/chunk-invariance): a test assertion that a streaming filter gives the same
  output however its input is split.

Each installs on its own. The [conformance docs](https://llmshieldproxy.com/docs/conformance) explain how
they fit together.

## Contributing, license and citation

Contributions are welcome; see [CONTRIBUTING.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/CONTRIBUTING.md). The most useful contribution is
an independent benchmark run against a gateway you operate. To work on the code:

```bash
git clone https://github.com/ninadphalak/LLM-Shield-Proxy.git
cd LLM-Shield-Proxy
python -m pip install -e ./pii-leak-benchmark -e ".[dev]"
python -m pytest
```

Source code is Apache 2.0; documentation and diagrams may carry CC BY 4.0 terms. See
[LICENSE](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LICENSE) and [NOTICE](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/NOTICE). To cite the software or one of the two reports, use
[CITATION.cff](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/CITATION.cff) or the [research page](https://llmshieldproxy.com/docs/research-publications), and give
the commit hash you ran.
