---
slug: /what-is-tested
title: What is tested, and how
sidebar_label: What is tested
description: For each way to run LLM-Shield-Proxy, how it is tested, by which CI job, and whether the program on the other side is the real one.
---

# What is tested, and how

The supported path is the first two rows: the HTTP proxy, with the base URL of the OpenAI or
Anthropic SDK changed. This page says how that path and every other one is tested on the main branch.

- **Tested with the real client in CI**: a CI job runs the real program on the other
  side of the proxy, such as the SDK, LiteLLM, the Redis server or a Kubernetes cluster.
- **Tested with a stand-in for the other side**: a CI job runs the proxy's code, and the test
  plays the other program.
- **Not yet run against the real thing**: no CI job runs it together with the program or
  platform it is made for.

No CI job calls a live model provider. A stand-in plays the provider, which is how a test can read
what the provider received.

[Use it with the tools you have](use-with-your-tools.md) has a short recipe for each tool in the table.

| Capability | How it is tested | CI job | Status |
| :--- | :--- | :--- | :--- |
| **HTTP proxy with the OpenAI SDK**: Chat Completions, streamed or not | The commands and Python of the [quick start](proxy.md) run against a container built from the commit. Only the host port and the provider's address and key differ. The test checks that the provider got no real address, and that the SDK's reply has it back. | [Out-of-the-Box Container & Wheel Tests](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with the real client in CI |
| **HTTP proxy with the Anthropic SDK**: Messages, streamed or not | The same test, with the Anthropic quick start. | [Out-of-the-Box Container & Wheel Tests](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with the real client in CI |
| **Container image and pip package** | The image is built, started, checked for health and stopped with a request still running. The package is built and installed into an empty virtual environment. | [Out-of-the-Box Container & Wheel Tests](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with the real client in CI |
| **Demo and leak check**: `llm-shield-proxy demo`, `pii-leak-benchmark selfcheck` | Both commands run as you would run them, with the settings the docs give. Both bring their own provider. | [Lint, Security Scan & Test](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with the real client in CI |
| **Other API formats**: OpenAI Responses, Gemini, Azure OpenAI, Amazon Bedrock, Ollama | The tests send HTTP requests in each format and answer them as the provider would. No SDK of these providers is run. | [Lint, Security Scan & Test](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with a stand-in for the other side |
| **LiteLLM guardrail**, LiteLLM 1.106.0 or later | LiteLLM's own guardrail code calls the proxy. Runs on three LiteLLM versions, the newest included, every week and when the related code changes. A running LiteLLM proxy with the documented configuration is also sent chats over HTTP, streamed and not. | [LiteLLM contract](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/litellm-contract.yml) | Tested with the real client in CI |
| **Guard API** (`/v1/guard/*`), called from your own code | The tests send the HTTP requests. The LiteLLM row covers LiteLLM's calls to the same API. | [Lint, Security Scan & Test](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with a stand-in for the other side |
| **Claude Code and Codex**, with `llm-shield-proxy agent` | The proxy is started for real. A small script takes the agent's place and sends one request the way the agent would. The real Claude Code 2.1.348 and Codex CLI 0.178.0 were run once by hand with this command. | [Lint, Security Scan & Test](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with a stand-in for the other side |
| **Claude Code**, with `ANTHROPIC_BASE_URL` | The newest Claude Code answers one prompt through the proxy, every week and when the test changes. The test checks that the provider got no real address, and that Claude Code printed it. See the [recipe](coding-agents.md#claude-code). | [Coding agents and the SDKs](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/tool-recipes.yml) | Tested with the real client in CI |
| **Continue CLI** (`cn`) | The same test, once on Chat Completions and once on Responses. The [recipe](coding-agents.md#continue) gives the `config.yaml`. | [Coding agents and the SDKs](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/tool-recipes.yml) | Tested with the real client in CI |
| **Open WebUI** | The compose file of the [recipe](guides/open-webui.md) is started with an image built from the commit. A chat is sent through Open WebUI's own API, streamed and not, every week and when the compose file or the test changes. Its login page is off in the test. | [Open WebUI](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/tool-recipes.yml) | Tested with the real client in CI |
| **Cline CLI** and **Aider** | The same test on Chat Completions. The [recipes](coding-agents.md#cline) give the settings. | [Coding agents and the SDKs](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/tool-recipes.yml) | Tested with the real client in CI |
| **Vercel AI SDK** | The newest SDK runs an agent with two tools, with its OpenAI, Anthropic and OpenRouter providers, streamed and not. The test checks that the tools and the answer got the real addresses and the provider got none. See the [recipe](guides/vercel-ai-sdk.md). | [Vercel AI SDK, LangChain and LlamaIndex](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/tool-recipes.yml) | Tested with the real client in CI |
| **LangChain** and **LlamaIndex** (Python) | The same agent. LangChain with OpenAI and Anthropic, LlamaIndex with OpenAI. See the [recipe](openwebui-langchain-recipe.md). | [Vercel AI SDK, LangChain and LlamaIndex](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/tool-recipes.yml) | Tested with the real client in CI |
| **n8n** | n8n is started with the compose file of the [recipe](guides/n8n.md) and an image built from the commit. Its command line imports and runs two workflows with the OpenAI Chat Model node. | [n8n](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/tool-recipes.yml) | Tested with the real client in CI |
| **OpenRouter** as the provider | OpenRouter needs a key, so it is not called. The real OpenAI SDK sends OpenRouter's extra fields and headers, and the test answers as OpenRouter's documentation describes, with comment lines and errors inside a stream. See the [recipe](guides/openrouter.md). | [Coding agents and the SDKs](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/tool-recipes.yml) | Tested with a stand-in for the other side |
| **Editor extensions of Continue and Cline** | CI does not run them. They can use the OpenAI format of the first row. Send one test request through the proxy and check its log before you rely on it. | none | Not yet run against the real thing |
| **Cursor** | Cursor's own servers build the prompt and send the request, also with your own API key, so a proxy on your machine cannot be in the path and Cursor sees the real values. Claude Code in Cursor's terminal sends its requests from your machine and can use the proxy. See [Cursor](coding-agents.md#cursor). | none | Not yet run against the real thing |
| **MCP gateway** (`/v1/mcp`), a [subset of MCP](integrations.md#mcp-integration-boundary) | The tests send JSON-RPC requests and play the MCP server. No MCP SDK is run. | [Lint, Security Scan & Test](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with a stand-in for the other side |
| **Redis**, shared by several workers or replicas | Two copies of the session store share one Redis 7 server. Clusters, Sentinel and TLS to Redis are not run. | [Lint, Security Scan & Test](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with the real client in CI |
| **Helm chart** for Kubernetes | The chart is installed on a Kubernetes cluster inside the CI job, with the image built from the commit: once with its default values, and once with the "Files and disks" example of the [deployment guide](deployment.md). Each time a request goes through the chart's Service, and a stand-in plays the provider. | [Helm Chart Installs on a Cluster](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with the real client in CI |
| **Terraform for AWS**: ECS and ElastiCache | The ECS module is validated and planned against a mocked AWS. CI does not apply either module. Read the plan, and try it in a test account first. | [Helm Render & Prometheus Rule Verification](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Not yet run against the real thing |
| **Envoy `ext_proc` listener** | Envoy 1.36 runs with the sample configuration and the image built from the commit. A stand-in plays the provider and shows that no real value reached it. Replies, streamed or not, have the values back, and nothing is sent when the listener fails or is not there. Other Envoy versions and body modes are not run. | [envoy-listener](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with the real client in CI |
| **Detection by pattern and entropy** | The proxy's recall and precision are measured on [labeled synthetic text](features/detection-scorecard.md) on every pull request, and the job fails if a figure drops. Your own traffic will differ. | [Proxy figures do not drop](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/scorecard.yml) | Tested with a stand-in for the other side |
| **Name detection with a local ONNX model** | One pinned multilingual model is downloaded and run. Another model needs your own check. | [Tier 3 ONNX NER (real inference)](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with the real client in CI |
| **Name detection with a service you run** (`NER_PLUGIN_URL`) | The tests play the service. | [Lint, Security Scan & Test](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with a stand-in for the other side |
| **[Masking modes](features/data-protection-pii-redaction/4-mode-per-request-masking-pipeline.md)** | The SDK rows use the default mode, made-up values. The tests set the other modes on HTTP requests and play the provider. | [Lint, Security Scan & Test](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/.github/workflows/ci.yml) | Tested with a stand-in for the other side |

A job's result for any commit is on the
[Actions page](https://github.com/ninadphalak/LLM-Shield-Proxy/actions). Features that are not in this
table are in [STABILITY.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/STABILITY.md).
What the proxy does not do is in [Limitations](limitations.md).
