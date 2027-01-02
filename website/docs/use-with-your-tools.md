---
slug: /use-with-your-tools
title: Use it with the tools you have
sidebar_label: Use it with your tools
description: One short recipe per tool for LLM-Shield-Proxy, with a status that says whether the real tool was run through it.
---

# Use it with the tools you have

Each recipe takes about five minutes. The status words are those of
[What is tested, and how](what-is-tested.md). For the tools that CI runs, the real tool sends a
made-up e-mail address through the proxy, a stand-in provider receives a different one, and the
tool shows the first one again. That runs every week with the newest release of the tool,
except Aider, which stays at a fixed version.

| Tool | How it connects | Status |
| --- | --- | --- |
| [LiteLLM](features/litellm-integration.md) | Built-in guardrail, LiteLLM 1.106.0 or later | Tested with the real client in CI |
| [Open WebUI](guides/open-webui.md) | One compose file, or the connection's URL | Tested with the real client in CI |
| [n8n](guides/n8n.md) | The Base URL of its OpenAI credential | Tested with the real client in CI |
| [Dify](guides/dify.md) | A model plug-in, or the OpenAI-API-compatible provider's URL | Not yet run against the real thing in CI. The plug-in was run once by hand with Dify 1.21.1 |
| [Claude Code](coding-agents.md#claude-code) | `ANTHROPIC_BASE_URL` | Tested with the real client in CI |
| [Claude Desktop](guides/claude-desktop.md) | The gateway setting of the app, with an API key | The app: Not yet run against the real thing. Its kinds of request were sent once by hand to the real Claude API |
| [Continue](coding-agents.md#continue) | `apiBase` in `config.yaml` | CLI: Tested with the real client in CI. Editor extension: Not yet run against the real thing |
| [Cline](coding-agents.md#cline) | `cline auth` with a base URL | CLI: Tested with the real client in CI. Editor extension: Not yet run against the real thing |
| [Aider](coding-agents.md#aider) | `OPENAI_API_BASE` | Tested with the real client in CI |
| [OpenAI and Anthropic SDKs](coding-agents.md#openai-and-anthropic-sdks) | `base_url` | Tested with the real client in CI (Python) |
| [Vercel AI SDK](guides/vercel-ai-sdk.md) | `baseURL` of the provider | Tested with the real client in CI |
| [LangChain and LlamaIndex](openwebui-langchain-recipe.md) | `base_url`, `api_base` | Tested with the real client in CI (Python) |
| [Haystack](guides/haystack.md) | `api_base_url` of `OpenAIChatGenerator` | Tested with the real client in CI |
| [OpenRouter](guides/openrouter.md) | `UPSTREAM_BASE_URL` of the proxy | Tested with a stand-in for the other side |
| [Codex CLI](coding-agents.md#one-command-for-claude-code-and-codex-cli) | `llm-shield-proxy agent codex` | Tested with a stand-in for the other side. The real CLI, 0.178.0, was run once by hand |
| [Gemini CLI](coding-agents.md#gemini-cli) | `llm-shield-proxy agent gemini`, with an API key (1.16.0 or later) | Tested with the real client in CI |
| [Cursor](coding-agents.md#cursor) | Its own servers send the requests, and see the real values | Not yet run against the real thing |

Using a router or aggregator? [Routers and aggregators](guides/routers-and-aggregators.md) has the base
URL to give the proxy for each.

Is your tool missing? If it lets you change the base URL of an OpenAI or Anthropic client, use the
[SDK recipe](coding-agents.md#openai-and-anthropic-sdks) as the pattern: the proxy's address and one
of its client keys. Then check the proxy's log for a `PII_REDACTION_EVENT` line.

What the proxy finds and misses is on [Limitations](limitations.md).
