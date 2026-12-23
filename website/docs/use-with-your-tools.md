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
tool shows the first one again. That runs every week with the newest release of the tool.

| Tool | How it connects | Status |
| --- | --- | --- |
| [LiteLLM](features/litellm-integration.md) | Built-in guardrail, LiteLLM 1.106.0 or later | Tested with the real client in CI |
| [Open WebUI](guides/open-webui.md) | One compose file, or the connection's URL | Tested with the real client in CI |
| [Claude Code](coding-agents.md#claude-code) | `ANTHROPIC_BASE_URL` | Tested with the real client in CI |
| [Continue](coding-agents.md#continue) | `apiBase` in `config.yaml` | CLI: Tested with the real client in CI. Editor extension: Not yet run against the real thing |
| [OpenAI and Anthropic SDKs](coding-agents.md#openai-and-anthropic-sdks) | `base_url` | Tested with the real client in CI (Python) |
| [Codex CLI](coding-agents.md#one-command-for-claude-code-and-codex-cli) | `llm-shield-proxy agent codex` | Tested with a stand-in for the other side. The real CLI, 0.178.0, was run once by hand |
| [Aider, Cline](coding-agents.md#settings-per-agent) | OpenAI-compatible base URL | Not yet run against the real thing |
| [Cursor](coding-agents.md#cursor) | Its own servers send the requests, and see the real values | Not yet run against the real thing |

Is your tool missing? If it lets you change the base URL of an OpenAI or Anthropic client, use the
[SDK recipe](coding-agents.md#openai-and-anthropic-sdks) as the pattern: the proxy's address and one
of its client keys. Then check the proxy's log for a `PII_REDACTION_EVENT` line.

What the proxy finds and misses is on [Limitations](limitations.md).
