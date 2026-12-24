# Integration Recipes

LLM-Shield-Proxy provides an OpenAI-compatible reverse-proxy endpoint and a scoped JSON-RPC gateway for MCP.

Short recipes per tool, each with its test status, are on [Use it with the tools you have](use-with-your-tools.md).
Below are starting-point configuration recipes for common frameworks.
[What is tested, and how](what-is-tested.md) says which paths CI runs against the real program.

## Available Examples

| Framework | Implementation Details |
|---|---|
| **LiteLLM** | Built-in guardrail `llm_shield_proxy` (LiteLLM 1.106.0 or later): LiteLLM keeps its model path and calls the Shield to redact and restore. See [Running behind LiteLLM](./features/litellm-integration.md). The other option puts the Shield in front: point LiteLLM's clients at the proxy via standard `OPENAI_API_BASE` overrides, and the proxy calls LiteLLM. That second option is not run in this project's CI. |
| **Open WebUI** | Set `OPENAI_API_BASE_URL` in Open WebUI to point to the proxy. See [Open WebUI through the proxy](guides/open-webui.md). |
| **LangChain** | Use standard `ChatOpenAI` instantiation with `openai_api_base` set to the proxy. See [the recipe](openwebui-langchain-recipe.md). |
| **LlamaIndex** | Use the OpenAI LLM adapter with overridden `api_base`. See [the recipe](openwebui-langchain-recipe.md). |
| **Envoy (`ext_proc`)** | Sample `envoy.yaml` configuring the `ext_proc` gRPC filter to stream HTTP bodies to the proxy over a Unix Domain Socket. |

*You can find the raw configuration files and smoke test scripts in the `examples/integrations/` directory of the repository.*

### LiteLLM behind the proxy

The table above covers pointing LiteLLM *at* the proxy, so the proxy owns the upstream call.
LiteLLM can also call the proxy as a guardrail and keep its own model path, routing, retries and
budgets. LiteLLM includes this as a built-in guardrail, `guardrail: llm_shield_proxy`, documented
on [LiteLLM's guardrail page](https://docs.litellm.ai/docs/proxy/guardrails/llm_shield_proxy); it
ships in LiteLLM 1.106.0 and later. On earlier LiteLLM versions, load a guardrail class from this
repository by dotted path, or use LiteLLM's `generic_guardrail_api`.
All three wirings, what each costs, and the streaming settings that have to move together are in
[Running behind LiteLLM](./features/litellm-integration.md).

## MCP Integration Boundary
The `POST /v1/mcp` endpoint supports a strict subset of JSON-RPC methods (`tools/list`, `tools/call`, `resources/read`) required for tool governance.

**Important:** It does *not* implement the full MCP Streamable HTTP transport specification (e.g., capability negotiation, full session management). Do not attempt to point a generic, full-featured MCP SDK client at this endpoint, as initialization handshakes will fail. An MCP server behind it must answer with JSON; [what works today](guides/mcp-tool-governance.md#what-works-today-and-what-does-not). Use the provided JSON-RPC example client for evaluating tool governance.
