---
slug: /use-with-your-tools
title: Use it with the tools you have
sidebar_label: Use it with your tools
description: One short recipe per tool for LLM-Shield-Proxy, with a status that says whether the real tool was run through it.
---

# Use it with the tools you have

Each recipe takes about five minutes. **Tested** means the real tool sent a made-up e-mail address
through the proxy, a stand-in provider received a different one, and the tool showed the first one
again. A CI workflow repeats each tested recipe every week with the newest release of the tool.

| Tool | How it connects | Status |
| --- | --- | --- |
| [LiteLLM](features/litellm-integration.md) | Built-in guardrail, LiteLLM 1.106.0 or later | Tested, 1.115.0 |
| [Open WebUI](guides/open-webui.md) | One compose file, or the connection's URL | Tested, 0.14.3 |
| [Claude Code](coding-agents.md#claude-code) | `ANTHROPIC_BASE_URL` | Tested, 2.1.357 |
| [Continue](coding-agents.md#continue) | `apiBase` in `config.yaml` | Tested with its CLI, 1.5.47. The editor extension was not run |
| [OpenAI and Anthropic SDKs](coding-agents.md#openai-and-anthropic-sdks) | `base_url` | Tested, Python |
| [Codex CLI](coding-agents.md#one-command-for-claude-code-and-codex-cli) | `llm-shield-proxy agent codex` | Run once by hand, 0.178.0. Not repeated in CI |
| [Cursor](coding-agents.md#cursor) | Base URL override | Not yet run against the real tool. Cursor's own servers see the real values |
| [Aider, Cline](coding-agents.md#settings-per-agent) | OpenAI-compatible base URL | Not yet run against the real tool |

Is your tool missing? If it lets you change the base URL of an OpenAI or Anthropic client, use the
[SDK recipe](coding-agents.md#openai-and-anthropic-sdks) as the pattern: the proxy's address and one
of its client keys. Then check the proxy's log for a `PII_REDACTION_EVENT` line.

What the proxy finds and misses is on [Limitations](limitations.md).
