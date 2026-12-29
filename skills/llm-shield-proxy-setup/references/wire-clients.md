# Point the clients at the proxy

Each client needs two things: the proxy's address in place of the provider's, and a client key in
place of the provider key. Nothing else in the application changes. [LiteLLM](#litellm) is the exception.

**Address.** Use the one that is right from where the client runs:

| Client runs | Address |
| :--- | :--- |
| On the same machine, or in the same pod as a sidecar | `http://127.0.0.1:8000` |
| In the same Compose project | `http://llm-shield:8000` |
| In the same cluster | `http://llm-shield-llm-shield-proxy.<namespace>.svc:8000` |

**`/v1` or not.** OpenAI clients need `/v1` at the end. The Anthropic SDK, Claude Code and the LiteLLM
guardrail need the address without it.

**Key.** Read the client key from the project's own configuration, as it read the provider key before.
Do not write it into the code. The examples use a variable named `SHIELD_CLIENT_KEY`.

If the project already sets `OPENAI_BASE_URL` and `OPENAI_API_KEY`, or `ANTHROPIC_BASE_URL` and
`ANTHROPIC_API_KEY`, change only those two values. The OpenAI and Anthropic SDKs for Python and Node.js read
them, so no code changes, unless the code passes an address of its own. The OpenAI SDKs do not read
`OPENAI_API_BASE`: with that name the calls go straight to the provider. In a Kubernetes manifest:

```yaml
- name: OPENAI_BASE_URL
  value: http://llm-shield-llm-shield-proxy.<namespace>.svc:8000/v1
- name: OPENAI_API_KEY
  valueFrom:
    secretKeyRef:
      name: llm-shield-client
      key: SHIELD_CLIENT_KEY
```

Streamed replies and tool calls need no setting. The proxy puts the values back in both. For boto3 see
[Amazon Bedrock](#amazon-bedrock). Calls to an MCP server go another way: see
[tool-rules.md](tool-rules.md).

Change every place that you found in step 1. A client that still calls the provider directly goes past
the proxy.

## OpenAI SDK

```python
client = OpenAI(base_url="http://127.0.0.1:8000/v1", api_key=os.environ["SHIELD_CLIENT_KEY"])
```

## Anthropic SDK

The proxy has `ANTHROPIC_API_KEY` and no `UPSTREAM_BASE_URL` (1.16.0 or later; see
[choose-settings.md](choose-settings.md#provider)). For the company's own gateway, set `UPSTREAM_BASE_URL` to
its address.

```python
client = Anthropic(base_url="http://127.0.0.1:8000", api_key=os.environ["SHIELD_CLIENT_KEY"])
```

## Azure OpenAI

```python
client = AzureOpenAI(azure_endpoint="http://127.0.0.1:8000", api_key=os.environ["SHIELD_CLIENT_KEY"], api_version="2024-10-21")
```

The address has no `/v1`. Keep the project's own `api_version` and deployment names. If the project sets
`AZURE_OPENAI_ENDPOINT` and `AZURE_OPENAI_API_KEY`, change only those two values.

A project that uses the plain `OpenAI` client with an address ending in `/openai/v1` keeps that ending:
`http://127.0.0.1:8000/openai/v1`.

The proxy holds an Azure key. If the project signs in to Azure without a key, tell the person that this
set-up needs one.

## Gemini

```python
client = genai.Client(api_key=os.environ["SHIELD_CLIENT_KEY"], http_options={"base_url": "http://127.0.0.1:8000"})
```

This is Google's own SDK, `google-genai`. The address has no `/v1`. A project that calls Gemini with an OpenAI
SDK follows [OpenAI SDK](#openai-sdk). The proxy needs no address for Google's SDK (1.16.0 or later). For the
OpenAI SDK it needs `UPSTREAM_BASE_URL`, which sends every request to Gemini: see
[choose-settings.md](choose-settings.md#provider).

## A local model or another named provider

One proxy serves a cloud provider and a local model together, so do not set up two. Name the local model in
`EXTRA_PROVIDERS` (1.16.0 or later):
[a local model or another provider next to the cloud ones](https://llmshieldproxy.com/docs/deployment#a-local-model-or-another-provider-next-to-the-cloud-ones).
The client puts the name in front of the path. The key is the proxy key, as for the others:

```python
client = OpenAI(base_url="http://127.0.0.1:8000/ollama/v1", api_key=os.environ["SHIELD_CLIENT_KEY"])
```

## Amazon Bedrock

With an OpenAI SDK, on Bedrock's OpenAI-compatible route:

```python
client = OpenAI(base_url="http://127.0.0.1:8000/openai/v1", api_key=os.environ["SHIELD_CLIENT_KEY"])
```

With boto3, the client key goes in the variable `AWS_BEARER_TOKEN_BEDROCK`. The AWS SDK sends such a key over
HTTPS only, so the proxy needs [TLS](https://llmshieldproxy.com/docs/deployment#tlshttps-deployment) first:

```python
client = boto3.client("bedrock-runtime", region_name="<region>", endpoint_url="https://<proxy>:8000")
```

Use this for `converse`. If the project streams its replies, use the OpenAI SDK as above, on Bedrock's
OpenAI-compatible route. That changes the application's code, so show it in the plan.

For the proxy with an AWS role in place of a Bedrock key:
[Bedrock with an AWS role](https://llmshieldproxy.com/docs/deployment#bedrock-with-an-aws-role).

## LangChain and LlamaIndex

```python
from langchain_openai import ChatOpenAI
model = ChatOpenAI(model="gpt-4o-mini", base_url="http://127.0.0.1:8000/v1", api_key=os.environ["SHIELD_CLIENT_KEY"])

from llama_index.llms.openai import OpenAI
model = OpenAI(model="gpt-4o-mini", api_base="http://127.0.0.1:8000/v1", api_key=os.environ["SHIELD_CLIENT_KEY"])
```

`ChatAnthropic` from `langchain_anthropic` takes `base_url` without `/v1`. Embeddings and other models
have an address of their own. Point each one at the proxy.
On `OpenAIEmbeddings` also set `check_embedding_ctx_length=False`. By default it sends token ids, which the proxy forwards as sent.

## Haystack

```python
generator = OpenAIChatGenerator(api_key=Secret.from_env_var("SHIELD_CLIENT_KEY"), api_base_url="http://127.0.0.1:8000/v1", model="gpt-4o-mini")
```

Embedders have an address of their own, and were not run through the proxy. More:
[Haystack](https://llmshieldproxy.com/docs/guides/haystack).

## Vercel AI SDK

```js
const openai = createOpenAI({ baseURL: 'http://127.0.0.1:8000/v1', apiKey: process.env.SHIELD_CLIENT_KEY });
```

`createAnthropic` takes the same two settings. Here its address does end in `/v1`. A model given as a
plain name, such as `'openai/gpt-4o'`, goes past the proxy. More:
[Vercel AI SDK](https://llmshieldproxy.com/docs/guides/vercel-ai-sdk).

## LiteLLM

LiteLLM keeps its models and provider keys. It calls the proxy to redact each request and to restore
each reply. This needs LiteLLM 1.106.0 or later. **An older LiteLLM starts anyway and sends everything
unredacted.** Check the version first with `litellm --version`, in its container if it has one
(`docker compose exec litellm litellm --version`).

Add to LiteLLM's `config.yaml`:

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

- `LLM_SHIELD_PROXY_API_KEY` holds the client key, where LiteLLM runs.
- `api_base` is the address as LiteLLM sees it, without `/v1`.
- The proxy needs no provider key on this route. `Provider key set: no` in its log is expected.
- LiteLLM keeps its provider keys. Do not put the client key in their place.
- The guardrail does not cover every LiteLLM route. Compare the routes the clients call with
  [which routes it covers](https://llmshieldproxy.com/docs/features/litellm-integration#turn-it-on).

## Open WebUI

For an instance that already runs, the person signs in as an administrator and opens **Settings**,
**Connections**. In the OpenAI connection they set the URL to the proxy's address with `/v1` and the key
to the client key. They turn off or change every other connection that names a provider. More:
[Open WebUI](https://llmshieldproxy.com/docs/guides/open-webui).

## n8n

In the **OpenAI** credential, **Base URL** is the proxy's address with `/v1` and **API Key** is the client
key. An HTTP Request node or another credential needs its own change. More:
[n8n](https://llmshieldproxy.com/docs/guides/n8n).

## Dify

The person installs the LLM-Shield-Proxy model plug-in and adds a model with the proxy's address, without
`/v1`, and the client key. Knowledge-base embeddings and other providers' models in Dify do not go through
the proxy. More: [Dify](https://llmshieldproxy.com/docs/guides/dify).

## Coding agents

For Claude Code, Codex CLI or Gemini CLI on the person's own machine, no set-up is needed. This starts the proxy,
runs the agent through it and stops the proxy at the end:

```bash
llm-shield-proxy agent claude
llm-shield-proxy agent codex
llm-shield-proxy agent gemini
```

It needs `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or `GEMINI_API_KEY` in the environment. For Claude Code without an API key, set
neither `ANTHROPIC_API_KEY` nor `UPSTREAM_API_KEY`: it then uses the person's own claude.ai login
([how](https://llmshieldproxy.com/docs/coding-agents#with-a-claudeai-login)). A sign-in with a
Claude Console account needs `ANTHROPIC_API_KEY`. A ChatGPT login does not work with Codex here, nor a Google login with Gemini CLI. The person starts the command in their own terminal.

For Claude Code with a proxy that already runs, the person sets these two variables:

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8000
export ANTHROPIC_AUTH_TOKEN=<client key>
```

Aider, Continue, Cline and Cursor: [coding agents](https://llmshieldproxy.com/docs/coding-agents).

## Plain HTTP

Replace the provider's host with the proxy's address and keep the path. Send the client key in the header
that held the provider key.

```bash
curl http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer $SHIELD_CLIENT_KEY" -H "Content-Type: application/json" \
  -d '{"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Repeat this address: sarah@example.com"}]}'
```

## A tool that is not here

If it lets you change the base URL of an OpenAI or Anthropic client, follow the SDK example. The full
list, with what was tested, is on
[Use it with the tools you have](https://llmshieldproxy.com/docs/use-with-your-tools).
