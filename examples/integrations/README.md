# Integration examples

These examples place LLM-Shield-Proxy on an explicit application traffic path. They are
starting points, not compatibility certifications. Pin image and package versions, run the
project's conformance suite, and exercise every API feature your application uses before a
production rollout.

| Integration | Example | Boundary to verify |
|---|---|---|
| LiteLLM | [`litellm/`](litellm/) | model aliases, authentication, streaming, tools, retries |
| Open WebUI | [`openwebui/`](openwebui/) | model discovery, chat streaming, task/RAG/audio endpoints |
| n8n | [`n8n/`](n8n/) | the credential's Base URL, HTTP Request nodes, other providers' credentials |
| Dify | [`dify/`](dify/), a model provider plug-in | chat models only; knowledge-base embeddings, HTTP nodes, other providers' models |
| LangChain | [`langchain_chat.py`](langchain_chat.py) | `ChatOpenAI` messages, tools, structured output, streaming |
| LlamaIndex | [`llamaindex_chat.py`](llamaindex_chat.py) | OpenAI LLM adapter, callbacks, streaming, retries |
| Envoy `ext_proc` | [`envoy/envoy.yaml`](envoy/envoy.yaml) | body modes, buffer limits, timeout/failure policy, UDS permissions. Run the proxy with `ENABLE_EXT_PROC=true` set explicitly (from PyPI: `llm-shield-proxy[ext-proc]`), run Envoy in group 10001 so that it can open the socket (`ENVOY_GID=10001` with the Envoy image), and keep `failure_mode_allow: false` |
| MCP JSON-RPC gateway | [`mcp_jsonrpc.py`](mcp_jsonrpc.py) | supported methods, policy resolver, upstream URL policy, response types |

## LiteLLM: built-in guardrail, in-process guardrail, or in front

`litellm/` has three wirings, and they are not interchangeable. Use the built-in guardrail
unless your LiteLLM is older than 1.106.0.

**Built-in** (LiteLLM 1.106.0 or later) — `litellm/config.builtin.yaml`. LiteLLM ships the
guardrail itself as `guardrail: llm_shield_proxy`, so nothing is mounted. See LiteLLM's
[LLM Shield Proxy guardrail](https://docs.litellm.ai/docs/proxy/guardrails/llm_shield_proxy)
page and [Running behind LiteLLM](../../website/docs/features/litellm-integration.md). Use
llm-shield-proxy 1.9.1 or later. Export a random `LITELLM_MASTER_KEY` before you start
LiteLLM, as the steps in `config.builtin.yaml` show: LiteLLM 1.113.3 refuses to start without
a master key, and refuses well-known example values such as `sk-1234`.

The in-process guardrail is for LiteLLM older than 1.106.0. "In front" puts the Shield before
LiteLLM instead, which is a different direction.

**In front** — `litellm/docker-compose.yml`. Clients call LLM Shield, which forwards to
LiteLLM. Nothing is installed into LiteLLM. The cost is that the shield then owns the
upstream path: LiteLLM's model routing, key management, retries and budgets sit behind it,
and the shield must be trusted with the route. `docker compose up` returns before LiteLLM
is ready, which takes about half a minute; until `docker compose logs litellm` shows
`Application startup complete`, a request through the shield answers 503.

**In-process** (LiteLLM older than 1.106.0) — `litellm/config.guardrail.yaml`. LiteLLM calls
the shield as a guardrail and keeps the model path. `pre_call` redacts the outbound request, `post_call` restores the reply,
and streaming replies are restored as chunks arrive rather than buffered. Mount
`litellm/litellm_guardrail.py` where the proxy can import it and reference
`litellm_guardrail.LLMShieldProxyGuardrail` by dotted path. No file in LiteLLM's repository is
modified, so there is nothing to keep in sync with upstream.

## Common client configuration

The HTTP examples use `http://localhost:8000/v1` and a non-provider client credential.
Configure the proxy to authenticate that client and inject a separately managed upstream key.
For a local evaluation, the compose files use `OVERRIDE_CLIENT_AUTH=true`; replace that with
the deployment's identity and policy controls before production use.

Do not send real personal or regulated data during initial evaluation. Use the synthetic
fixtures from the conformance suite and inspect the serialized request received by a controlled
mock upstream.

## MCP scope

`POST /v1/mcp` currently handles selected JSON-RPC 2.0 methods: `tools/list`, `tools/call`, and
`resources/read`, and the messages a client connects with. It is not a complete implementation
of MCP Streamable HTTP: it keeps no session, has no GET/SSE channel, and does not serve every
MCP method. The example calls this scoped gateway directly, without the handshake.
