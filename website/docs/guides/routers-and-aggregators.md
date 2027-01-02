---
slug: /guides/routers-and-aggregators
title: Routers and aggregators the proxy works in front of
sidebar_label: Routers and aggregators
description: The base URL to give LLM-Shield-Proxy for each OpenAI-compatible router or aggregator, and how each one was checked.
---

# Routers and aggregators the proxy works in front of

LLM-Shield-Proxy sits between your application and any router that speaks the OpenAI API. The router
and the provider behind it get stand-ins in place of the values the proxy detects, and
[detection is not complete](../limitations.md).

## Point the proxy at a router

**One router.** Set `UPSTREAM_BASE_URL` and `UPSTREAM_API_KEY`. Every request goes there. This example
uses OpenRouter:

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e UPSTREAM_BASE_URL=https://openrouter.ai/api/v1 \
  -e UPSTREAM_API_KEY=your-openrouter-key \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

**Several providers.** Give each one a name in `EXTRA_PROVIDERS` (version 1.16.0 or later). Clients use
`http://<proxy>/<name>/v1`. A provider that needs a key gets the name of the environment variable that
holds it, after a space:

```bash
OPENROUTER_API_KEY=sk-or-...
AZURE_KEY=...
EXTRA_PROVIDERS="ollama=http://localhost:11434,openrouter=https://openrouter.ai/api/v1 OPENROUTER_API_KEY,azure=https://<resource>.openai.azure.com AZURE_KEY"
```

The names `openai`, `api` and `model` are among those that are
[reserved](../deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones).

## The client's base URL

It depends on how the router's address ends.

| The router's address | With `UPSTREAM_BASE_URL` | With a name in `EXTRA_PROVIDERS` |
| --- | --- | --- |
| Ends in `/v1` | `http://127.0.0.1:8000/v1` | `http://127.0.0.1:8000/<name>/v1` |
| Is only a host and port, such as `http://localhost:11434` | `http://127.0.0.1:8000/v1` | `http://127.0.0.1:8000/<name>/v1` |
| Ends in another path | `http://127.0.0.1:8000`, without `/v1` | `http://127.0.0.1:8000/<name>`, without `/v1` |

## Addresses

"Not run: from its documentation" means that no request was sent to that router through the proxy. The
address was taken from the router's own documentation or README, read on 2026-12-29. Model names,
extra headers and errors of these routers were not checked.

### Hosted

| Router | Base URL to give the proxy | How it was checked |
| --- | --- | --- |
| [OpenRouter](openrouter.md) | `https://openrouter.ai/api/v1` | run against the real service on 2026-12-29 |
| AIMLAPI | `https://api.aimlapi.com/v1` | not run: from its documentation |
| Amazon Bedrock, its OpenAI-compatible address, with a Bedrock API key | `https://bedrock-runtime.<region>.amazonaws.com/openai/v1` | not run: from its documentation |
| Azure AI Foundry model router | `https://<resource>.services.ai.azure.com/openai/v1` | not run: from its documentation |
| Cline API (chat) | `https://api.cline.bot/api/v1` | not run: from its documentation |
| Cloudflare AI Gateway | `https://gateway.ai.cloudflare.com/v1/<account>/<gateway>/compat` (no `/v1` at the end) | not run: from its documentation |
| DeepInfra | `https://api.deepinfra.com/v1/openai` (no `/v1` at the end) | not run: from its documentation |
| Fireworks | `https://api.fireworks.ai/inference/v1` | not run: from its documentation |
| Groq | `https://api.groq.com/openai/v1` | not run: from its documentation |
| Hugging Face Inference Providers (chat) | `https://router.huggingface.co/v1` | not run: from its documentation |
| Kilo gateway | `https://ai-gateway.kilo.ai/api/v1` | not run: from its documentation |
| LLM Gateway | `https://api.llmgateway.io/v1` | not run: from its documentation |
| nexos.ai | `https://api.nexos.ai/v1` | not run: from its documentation |
| Novita | `https://api.novita.ai/openai/v1` | not run: from its documentation |
| Requesty | `https://router.requesty.ai/v1` | not run: from its documentation |
| Together AI | `https://api.together.ai/v1` | not run: from its documentation |
| Vercel AI Gateway | `https://ai-gateway.vercel.sh/v1` | not run: from its documentation |

Cloudflare's documentation calls `/compat` deprecated for calls to a single model and gives
`https://api.cloudflare.com/client/v4/accounts/<id>/ai/v1` as the new address.

### Hosted in Europe

The middle column is what the provider's own pages said about the place on 2026-12-30. The proxy cannot
check it, so ask the provider before you rely on it. It says nothing about who owns the company. No
request was sent to these addresses through the proxy.

For the EU addresses of OpenAI, Azure, Amazon Bedrock and Google Cloud, and for where to run the proxy and Redis, see
[keeping data in the EU](/docs/compliance/keep-data-in-the-eu).

| Provider | Base URL to give the proxy | Where its pages say it runs | How it was checked |
| --- | --- | --- | --- |
| Berget AI | `https://api.berget.ai/v1` | [Stockholm, Sweden](https://docs.berget.ai/quickstart) | not run: from its documentation |
| GreenPT | `https://api.greenpt.ai/v1` | [the EU, with several hosting companies](https://docs.greenpt.ai/privacy/locations) | not run: from its documentation |
| IONOS AI Model Hub | `https://openai.inference.de-txl.ionos.com/v1` | [Berlin, Germany](https://learn.cloud.ionos.com/foundational/products/AI/ai-model-hub.html) | not run: from its documentation |
| Mistral AI, its EU address | `https://api.eu.mistral.ai/v1` | [data centers in EU and EFTA countries](https://docs.mistral.ai/inference/regional-inference) | not run: from its documentation |
| OVHcloud AI Endpoints | `https://oai.endpoints.kepler.ai.cloud.ovh.net/v1` | ["hosted in Europe"](https://docs.ovhcloud.com/en/guides/public-cloud/ai-machine-learning/ai-endpoints-capabilities) | not run: from its documentation |
| Regolo.ai | `https://api.regolo.ai/v1` | [the EU](https://regolo.ai/openai-replacement-eu-base-url-regolo/) | not run: from its documentation |
| Requesty, its EU address | `https://router.eu.requesty.ai/v1` | [the router in Frankfurt, Germany. The model you pick can run elsewhere](https://www.requesty.ai/eu) | not run: from its documentation |
| Scaleway Generative APIs | `https://api.scaleway.ai/v1` | [Paris, France](https://www.scaleway.com/en/docs/generative-apis/faq/) | not run: from its documentation |
| STACKIT AI Model Serving | `https://api.openai-compat.model-serving.eu01.onstackit.cloud/v1` | [`eu01` is Germany](https://docs.stackit.cloud/platform/regions/) | not run: from its documentation |

Two addresses are easy to take for European ones:

- `https://api.mistral.ai/v1` is Mistral's global address. Its page says that Mistral
  [does not commit to a place](https://docs.mistral.ai/inference/regional-inference) for it. Use the EU address above.
- `https://api.tokenfactory.nebius.com/v1` is the global address of Nebius Token Factory. Its page says that it
  [does not guarantee a region](https://docs.tokenfactory.nebius.com/public-serverless) for public endpoints.

OVHcloud's page allows requests without a key, with a low limit. In `EXTRA_PROVIDERS`, such a provider is written with
no variable name: `EXTRA_PROVIDERS="ovh=https://oai.endpoints.kepler.ai.cloud.ovh.net/v1"`.

### Self-hosted

The ports are the ones in each project's README. Change them to match your install.

| Router | Base URL to give the proxy | How it was checked |
| --- | --- | --- |
| AISIX | `http://localhost:3000/v1` | not run: from its documentation |
| GoModel | `http://localhost:8080/v1` | not run: from its documentation |
| LLM Gateway, self-hosted | `http://localhost:4001/v1` | not run: from its documentation |
| magpie | `http://127.0.0.1:3425/v1` | not run: from its documentation |
| Manifest | `http://localhost:2099/v1` | not run: from its documentation |
| MLflow AI Gateway | `http://localhost:5000/gateway/mlflow/v1` | not run: from its documentation |
| octopus | `http://127.0.0.1:8080/v1` | not run: from its documentation |
| Olla | `http://localhost:40114/olla/openai/v1` | not run: from its documentation |
| OmniRoute | `http://localhost:20128/v1` | not run: from its documentation |
| OrcaRouter-Lite | `http://localhost:8000/v1` | not run: from its documentation |
| Otari | `http://localhost:8000/api/v1` | not run: from its documentation |
| respan gateway | `http://localhost:8080/v1` | not run: from its documentation |

OrcaRouter-Lite and Otari use port 8000, as the proxy does. Run one of the two on another port.

With the proxy in Docker, `localhost` is the container itself. Use `host.docker.internal` for a router
on the same computer, as for
[a model server of your own](../proxy.md#a-model-server-of-your-own-ollama-vllm-lm-studio).

## If your router is not listed

Any OpenAI-compatible address works the same way. Start the proxy with it, then send one request with a
made-up address and look for the line in the proxy's log:

```bash
curl http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer sk-my-client-key" -H "Content-Type: application/json" \
  -d '{"model": "<a model of your router>", "messages": [{"role": "user", "content": "Repeat this address: sarah@example.com"}]}'

docker logs shield 2>&1 | grep PII_REDACTION_EVENT
```

The reply should show `sarah@example.com`, and the log should have one line for the request. With a
named provider, or an address that does not end in `/v1`, change the path as in
[the table above](#the-clients-base-url).

If a router does not work, report it in the
[repository's issues](https://github.com/ninadphalak/LLM-Shield-Proxy/issues). Leave keys and real
personal data out of the report.
