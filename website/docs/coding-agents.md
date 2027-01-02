---
slug: /coding-agents
title: Coding agents behind the proxy
sidebar_label: Coding agents
description: How to point Claude Code, Codex CLI, Gemini CLI, Aider, Continue and Cline at LLM-Shield-Proxy, which routes each one calls, what works, and what does not work yet.
---

# Coding agents behind the proxy

This page says how to point a coding agent at LLM-Shield-Proxy, which routes each agent calls,
and what works today. Every statement about the proxy on this page was checked against the
proxy with a local stand-in provider. CI runs Claude Code, Gemini CLI, the Continue and Cline CLIs, Aider and
the OpenAI and Anthropic SDKs through it: see [Tested recipes](#tested-recipes). Codex CLI 0.178.0
was run once by hand, with the command below, and is not part of a CI job. The
editor extensions were not run. Their settings come from their own public documentation, so check it for your version.

## One command for Claude Code, Codex CLI and Gemini CLI {#one-command-for-claude-code-and-codex-cli}

`llm-shield-proxy agent` starts the proxy, opens the agent through it in the same terminal, and
stops the proxy when the agent exits. Put your provider key in the environment and name the agent:

```bash
pip install llm-shield-proxy

export ANTHROPIC_API_KEY=your-anthropic-key
llm-shield-proxy agent claude

export OPENAI_API_KEY=your-openai-key
llm-shield-proxy agent codex

export GEMINI_API_KEY=your-gemini-key
llm-shield-proxy agent gemini
```

If you signed in to Claude Code with a claude.ai account and have no API key, leave
`ANTHROPIC_API_KEY` out. See [with a claude.ai login](#with-a-claudeai-login).
Gemini CLI needs an API key. A Google login does not work: see [Gemini CLI](#gemini-cli). `agent gemini` and
the claude.ai login need version 1.16.0 or later.

Anything after the agent's name goes to the agent unchanged, so
`llm-shield-proxy agent claude -p "explain this repo"`,
`llm-shield-proxy agent codex exec "fix the failing test"` and
`llm-shield-proxy agent gemini -p "explain this repo"` work as they do without the proxy.
Options for the command itself go before the agent's name.

To resume a session, run `llm-shield-proxy agent claude --resume <id>`,
`llm-shield-proxy agent codex resume <id>` or `llm-shield-proxy agent gemini --resume <id>`, with the id
the agent printed. Do not use the agent's own resume line: after a launcher run, Claude Code and Codex
cannot follow it, and Gemini CLI would start without the proxy. When you run the command in a terminal,
its last line shows the form to use. This line needs version 1.16.0 or later.
Resuming with an id was checked with Gemini CLI 0.74.1.

Each run starts its own proxy on a free port and stops it at the end. So `agent claude`,
`agent codex` and `agent gemini` can run at the same time, and there is nothing to manage.

What it does on each run:

- **Starts the proxy on `127.0.0.1` only**, on a free port, with one worker and a client key made
  for this run. Nothing else on the network can reach it. The agent reaches it over plain http, so
  `TLS_CERT_FILE`, `TLS_KEY_FILE` and `CLIENT_CA_FILE` are not used for the run, and one line says so
  when they are set in your environment. A proxy you start yourself still uses them.
- **Points the agent at the proxy.** Claude Code gets `ANTHROPIC_BASE_URL` and
  `ANTHROPIC_AUTH_TOKEN`, in its environment and in a settings file passed with `--settings`, which
  wins over the `env` block of your own settings files. A `CLAUDE_CODE_USE_BEDROCK`,
  `CLAUDE_CODE_USE_VERTEX` or `CLAUDE_CODE_USE_FOUNDRY` switch is cleared for the run, so its
  requests cannot go to a cloud provider past the proxy. Codex gets a model provider of its own,
  given with `-c` on its command line (base URL, key variable and `wire_api = "responses"`), so
  your `~/.codex/config.toml` is not changed and a ChatGPT login is not used.
  Gemini CLI gets `GOOGLE_GEMINI_BASE_URL` and `GEMINI_API_KEY` in its environment.
- **Keeps the proxy's settings out of the agent's environment.** The proxy gets your whole
  environment. The agent gets it without the proxy's own settings: the provider keys
  (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `UPSTREAM_API_KEY` and the others),
  `SHIELD_ENCRYPTION_KEY`, `VALID_VIRTUAL_KEYS`, `REDIS_URL`, the Vault, OPA and other service
  addresses, and the paths of key, certificate and policy files. `HOST`, `PORT`, `WORKERS`,
  `LOG_LEVEL` and `AWS_REGION` stay, because other programs use those names. With
  `BEDROCK_AUTH=sigv4` the AWS keys (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
  `AWS_SESSION_TOKEN`) are left out too. The standard OpenTelemetry variables (`OTEL_*`) stay,
  because an agent can send its own telemetry with them, and `OTEL_EXPORTER_OTLP_HEADERS` can hold
  a collector key. To keep that key from the agent, unset the variable in the shell that runs the
  command and give the proxy its collector with `TELEMETRY_ENABLED=true`, `TELEMETRY_ENDPOINT_URL`
  and `TELEMETRY_API_KEY` (sent as the `Authorization` header),
  which the agent does not get. `--dry-run` prints the names left out. The agent still
  runs as your user, so it can read the files you can read. If the project the agent works on
  needs one of these names, such as a `REDIS_URL` for its tests, put that project's own value in
  the project's `.env` file, or start the agent with `--agent-command` and a script that sets it.
- **Keeps the encryption key.** It uses `SHIELD_ENCRYPTION_KEY` when you set it. Otherwise it makes
  one on the first run and keeps it in `llm-shield-proxy/agent-encryption-key` in your config
  folder (`~/.config` on Linux and macOS, `%APPDATA%` on Windows), readable by you only.
  `--key-file` names another file.
- **Keeps a continued session as it was.** The session id and the agent's client key come from that key
  and the folder you run the command in. So a session that you continue there (`claude -c`, `claude
  --resume`, `codex resume`) gets the same stand-ins as before, and the provider's prompt cache and
  Claude's earlier thinking still fit. Two chats in one folder get the same stand-in for the same value.
  One thing is not carried over: which odd values are passwords. When the agent wrote a summary of a long
  chat (`/compact`) and the word "password" is not beside the password there, it is sent after you continue.
- **Sets the defaults this page recommends.** `SYNTAX_HASHES=keep` and `SCAN_CACHE_ENABLED=true`,
  with an `X-Session-ID` for the run sent by the agent (Claude Code through
  `ANTHROPIC_CUSTOM_HEADERS`, Codex through the provider's `http_headers`, Gemini CLI through
  `GEMINI_CLI_CUSTOM_HEADERS`). A value you set in the
  environment wins.
- **Reads no settings file from your project.** The proxy runs in a private temporary folder, so
  a `.env`, `config.yaml` or `policies.yaml` in the folder the agent works on is not read. Other
  proxy settings come from your environment, as when you start the proxy yourself. A relative path in
  `POLICIES_FILE_PATH`, or in another setting that names a file for the proxy to read or write (audit
  log and key, custom patterns, name model, outbound TLS files), means the folder you run the command in.
  A policy file set this way applies to the agent. The agent's client key is not one you set, so the
  agent gets the policy's `default_role`. Without one it is refused with `HTTP 403` (`FAIL_CLOSED`).
- **Fails closed.** If the proxy stops while the agent runs, the agent's requests fail and none
  reaches the provider. The command then shows the proxy's last output.

Ctrl-C reaches the agent only, so it does what it does in the agent. The proxy's own output goes
to a file that is removed at the end; `--proxy-log FILE` keeps a copy. `--dry-run` prints what
would run, with the keys shortened, and starts nothing. `--upstream URL` sends the requests to
another provider or gateway; the proxy then sends `UPSTREAM_API_KEY` to it.

Only the model requests go through the proxy. Other connections the agent makes itself, such as
update checks, telemetry and MCP servers, go where they always did.

The command was run once by hand with Claude Code 2.1.348 (`claude -p`) and Codex CLI 0.178.0
(`codex exec`) against a local stand-in provider. Each request reached the stand-in with an e-mail
address and an AWS key replaced, and the agent showed the reply. In CI a small script takes the
agent's place. The real Gemini CLI runs with this command every week.

### With a claude.ai login

This needs version 1.16.0 or later.

```bash
llm-shield-proxy agent claude
```

With no `ANTHROPIC_API_KEY` and no `UPSTREAM_API_KEY` set, Claude Code uses its own claude.ai login,
and your plan's usage limits apply. If you are not signed in yet, Claude Code asks you to. One line at
the start says that a claude.ai sign-in is needed. Your Anthropic account's terms apply to your use of your
own sign-in.

This does not work for a sign-in with a Claude Console account, which gives Claude Code an API key: set
`ANTHROPIC_API_KEY` for that. Without it, the proxy answers `HTTP 400` and says so. In air-gapped mode the
command needs an API key too.

What changes for a run with a claude.ai login:

- **The login goes to Anthropic only.** The proxy sends it to `https://api.anthropic.com`, in the
  `Authorization` header Claude Code put it in, with the headers Anthropic needs next to it. It goes
  with the two calls Claude Code makes for a prompt, `/v1/messages` and `/v1/messages/count_tokens`.
  Another host, a failover included, never gets it. The proxy does not store it or write it to a log.
- **The proxy still asks for a key.** The key made for the run is sent in `X-Shield-Virtual-Key`. The
  proxy checks it and removes it, so another program that does not have it gets `HTTP 401` (unless you
  turned on `OVERRIDE_CLIENT_AUTH` or `ENABLE_OPEN_BYOK_PASSTHROUGH`; it never gets your login).
- **Prompts are scanned as with an API key.**
- **Other Claude Code keys are not used.** `ANTHROPIC_AUTH_TOKEN`, and a key or an `apiKeyHelper` in
  your Claude Code settings files, are left out for the run. If you pass your own `--settings`, what
  your settings files say applies.

`--upstream` with another address needs `UPSTREAM_API_KEY`.

Tested with Claude Code 2.1.322 (`claude -p`) and an invented login, against a stand-in for
`api.anthropic.com`. It was also run once by hand with a real claude.ai sign-in (Claude Code 2.1.322, Windows,
2026-12-28). Interactive mode, other versions, macOS and Linux were not run with a real sign-in.

### Gemini CLI

This needs version 1.16.0 or later.

```bash
export GEMINI_API_KEY=your-gemini-key
llm-shield-proxy agent gemini -p "Repeat this address: sarah@example.com"
```

**This needs a Gemini API key. It does not work with "Login with Google" or Vertex AI.** Google's
[terms notice](https://github.com/google-gemini/gemini-cli/blob/main/docs/resources/tos-privacy.md) for
Gemini CLI does not allow other software to use the service behind that login. With no
`GEMINI_API_KEY` and no `UPSTREAM_API_KEY`, the command says so and starts nothing.

- **A saved Google login is not used for the run.** The command sets `GEMINI_CLI_AUTH_OVERRIDE=gemini-api-key`,
  which wins over the sign-in in your `~/.gemini/settings.json`. That file is not changed.
- **A Google login cannot take a prompt past the proxy.** If a project's own `.gemini/settings.json` picks a
  Google login or Vertex AI, or you pick one with `/auth`, the CLI's requests fail. The address in the error ends in
  `.invalid`. Start the command again, and pick **Use Gemini API key** if the CLI asks.
- **Cleared for the run:** `GOOGLE_API_KEY`, `GOOGLE_GENAI_USE_GCA`, `GOOGLE_GENAI_USE_VERTEXAI` and
  `GEMINI_CLI_USE_COMPUTE_ADC`. Your own `GEMINI_CLI_CUSTOM_HEADERS` is replaced.
- **Not through the proxy:** the CLI's usage statistics (`play.googleapis.com`), its update check, MCP
  servers and pages it fetches itself.
- **The CLI's Docker or Podman sandbox does not work with this command.** The proxy listens on `127.0.0.1`,
  which a container cannot reach, so the requests fail.

Tested with Gemini CLI 0.74.1 (`gemini -p`) and invented keys against a local stand-in for the Gemini API, under
the `balanced`, `strict` and `permissive` profiles, with and without a saved Google login. The interactive screen was not tested,
and it was not run against Google with a real key.

## Before you start

To start the proxy yourself instead, give it a client key, your provider keys and an encryption key. Set
no provider address: one proxy then serves Claude Code and Codex CLI at once, and the path each one calls
decides the provider. This needs version 1.16.0 or later.

```bash
export VALID_VIRTUAL_KEYS=sk-my-agent-key
export ANTHROPIC_API_KEY=your-anthropic-key          # for Claude Code
export OPENAI_API_KEY=your-openai-key                # for Codex CLI, Aider, Continue and Cline
export SHIELD_ENCRYPTION_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
export SYNTAX_HASHES=keep   # send git hashes, lock-file and image digests unchanged
llm-shield-proxy --host 127.0.0.1 --port 8000
```

The agent sends `sk-my-agent-key`. The proxy replaces it with the provider key. One provider key is enough
when you use one provider. If `UPSTREAM_BASE_URL` is set, in the shell or in a `.env` file the proxy reads,
every request goes to that address. Up to 1.15.0, set it: `https://api.anthropic.com` or
`https://api.openai.com`, one proxy for each.

`SYNTAX_HASHES=keep` sends a hash written in its own syntax (`sha256:<hex>`, `sha512-` integrity strings, image digests, git's `commit`, `index` and `Merge:` lines) unchanged when no key-like word or credential label is near it. What it gives up: a password hash written that way, such as a line of `sha256:<hex>` in a file the agent reads, also reaches the provider. Since 1.13.0 this is the default for all traffic; `redact` replaces these hashes, as 1.12.0 did.

Set `SHIELD_ENCRYPTION_KEY` yourself and keep it. Without it, each proxy process picks a
random key, so the made-up values that stand in for your data change after a restart and
differ between worker processes. A coding agent sends its whole conversation again on every
turn. With changing stand-ins the provider sees a different prompt each time: its prompt
cache does not match, and Claude's newer models refuse their own earlier thinking.

### One proxy for two providers

The proxy of the section above already does this: give it both keys and no `UPSTREAM_BASE_URL`. Point Claude
Code at `http://127.0.0.1:8000` and Codex CLI at `http://127.0.0.1:8000/v1`. This needs version 1.16.0 or later.

**A local model too.** Name it in
[`EXTRA_PROVIDERS`](deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones) before you start
the proxy:

```bash
export EXTRA_PROVIDERS="ollama=http://localhost:11434"
```

Then point Codex CLI (`base_url`), Aider (`OPENAI_API_BASE`) or Continue (`apiBase`) at
`http://127.0.0.1:8000/ollama/v1`, with `sk-my-agent-key` and the model server's model name. A tool that stays
on `/v1` keeps using the cloud provider. These three were not run against a local model. Codex CLI needs a
model server that has the Responses API.

Azure OpenAI, OpenRouter, Groq and a company gateway are not chosen by path. Give each one a name in
`EXTRA_PROVIDERS`, or set its address in `UPSTREAM_BASE_URL`, which sends every request there.

Other ways, for instance on 1.15.0 or with a different address for each tool:

- **A second proxy on another port.** Give each proxy its own `UPSTREAM_BASE_URL` and `--port`.
- **A header from Claude Code.** Set `UPSTREAM_BASE_URL=https://api.openai.com` and
  `ALLOW_CLIENT_UPSTREAM_OVERRIDE=true` on the proxy, and
  `ANTHROPIC_CUSTOM_HEADERS="X-Upstream-Base-Url: https://api.anthropic.com"` where you run Claude Code. With
  this setting anyone who has a proxy key can choose the provider and use the proxy's key for it, so turn it on
  only when each of them may use every provider key the proxy holds.
- **A gateway behind the proxy.** Set `UPSTREAM_BASE_URL` to a gateway that accepts both the Anthropic and the
  OpenAI API, and `UPSTREAM_API_KEY` to the gateway's key. For LiteLLM, see the
  [LiteLLM recipe](litellm-ollama-recipe.md).

## Tested recipes

Each recipe starts from the proxy of the section above, on `http://127.0.0.1:8000`. In a tested
one the real tool sent an e-mail address, the provider got a made-up one, and the tool showed the
real one. The `tool-recipes` workflow repeats this every week with the newest release of each tool,
except Aider, which stays at the version named below.

### Claude Code

The proxy needs `ANTHROPIC_API_KEY`.

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8000
export ANTHROPIC_AUTH_TOKEN=sk-my-agent-key
claude -p "Repeat this address: sarah@example.com"
```

Tested with Claude Code 2.1.357 on 2026-12-23

### Continue

The proxy needs `OPENAI_API_KEY`. Put this in `~/.continue/config.yaml`:

```yaml
name: shield
version: 0.0.1
schema: v1
models:
  - name: Through the Shield
    provider: openai
    model: gpt-4o-mini
    apiBase: http://127.0.0.1:8000/v1
    apiKey: sk-my-agent-key
    roles: [chat]
```

Then run `cn -p "Repeat this address: sarah@example.com"`. The editor extension reads the same
file; it was not run here.

Tested with the Continue CLI 1.5.47 on 2026-12-23

### Cline

The proxy needs `OPENAI_API_KEY`.

```bash
cline auth -p openai-compatible -k sk-my-agent-key -m gpt-4o-mini -b http://127.0.0.1:8000/v1
cline --plan "Repeat this address: sarah@example.com"
```

The editor extension has the same settings under **API Provider**, **OpenAI Compatible**. It was
not run here.

Tested with the Cline CLI 3.0.77 on 2026-12-23

### Aider

The proxy needs `OPENAI_API_KEY`. Aider 0.86.2 needs Python 3.10, 3.11 or 3.12; with a
newer Python its installation can fail. Aider reads `OPENAI_API_BASE`. The OpenAI SDKs do not: for them use
`OPENAI_BASE_URL`.

```bash
export OPENAI_API_BASE=http://127.0.0.1:8000/v1
export OPENAI_API_KEY=sk-my-agent-key
aider --model openai/gpt-4o-mini --chat-mode ask --message "Repeat this address: sarah@example.com"
```

Tested with Aider 0.86.2 on 2026-12-23

### OpenAI and Anthropic SDKs

```python
from openai import OpenAI
client = OpenAI(base_url="http://127.0.0.1:8000/v1", api_key="sk-my-agent-key")

from anthropic import Anthropic
client = Anthropic(base_url="http://127.0.0.1:8000", api_key="sk-my-agent-key")
```

The OpenAI address ends in `/v1`. The Anthropic one does not.

Tested with openai 3.76.1 and anthropic 2.25.0 (Python) on 2026-12-23

### Cursor

Not yet run against the real thing, and not recommended. Cursor builds the prompt on its own
servers and sends the model request from there, also when you use your own API key
([Cursor's data use page](https://cursor.com/data-use)). So:

- Cursor receives the real values before the proxy can replace them.
- The proxy needs a public HTTPS address. `http://127.0.0.1:8000` does not work.

If only the model provider must not see the values, open Cursor's settings, **Models**, turn on
**Override OpenAI Base URL**, and give the proxy's public address with `/v1` and a client key.
Claude Code in Cursor's terminal sends its requests from your machine, so the recipe above works there.

## Settings per agent

| Agent | What to set | Routes it calls through the proxy |
| --- | --- | --- |
| Claude Code | `ANTHROPIC_BASE_URL=http://127.0.0.1:8000` and `ANTHROPIC_AUTH_TOKEN=sk-my-agent-key` (sent as `Authorization: Bearer`) or `ANTHROPIC_API_KEY=sk-my-agent-key` (sent as `x-api-key`) | `POST /v1/messages?beta=true` (streamed), `POST /v1/messages/count_tokens`, `HEAD /api/hello`, and `GET /v1/models` when `CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY=1` |
| Codex CLI | In `~/.codex/config.toml`: `openai_base_url = "http://127.0.0.1:8000/v1"` with an API key, or a `[model_providers.<id>]` entry with `base_url`, `env_key` and `wire_api = "responses"` | `POST /v1/responses` (streamed) |
| Gemini CLI | `GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8000` and `GEMINI_API_KEY=sk-my-agent-key` (sent as `x-goog-api-key`), with **Use Gemini API key** as the sign-in. A saved Google login goes past the proxy, so `llm-shield-proxy agent gemini` is safer | `POST /v1beta/models/<model>:streamGenerateContent?alt=sse`, `POST /v1beta/models/<model>:generateContent` |
| Aider | `OPENAI_API_BASE=http://127.0.0.1:8000/v1`, `OPENAI_API_KEY=sk-my-agent-key`, and the model name with the `openai/` prefix | `POST /v1/chat/completions` |
| Continue | On the model in `config.yaml`: `provider: openai`, `apiBase: http://127.0.0.1:8000/v1`, `apiKey: sk-my-agent-key` | `POST /v1/chat/completions`, or `POST /v1/responses` for o-series and gpt-5 models unless `useResponsesApi: false` |
| Cline | API Provider "OpenAI Compatible", Base URL `http://127.0.0.1:8000/v1`, API Key `sk-my-agent-key`, and a Model ID | `POST /v1/chat/completions` |

### UPSTREAM_BASE_URL for OpenAI-compatible providers

A client that speaks the OpenAI chat completions API can use another provider through the
proxy. Point the client at the proxy (`base_url` of `http://127.0.0.1:8000/v1`) and set
`UPSTREAM_BASE_URL` to the provider's own OpenAI base URL. A test run with the OpenAI Python
client, streamed and not streamed, against a local stand-in for each provider showed these values
working:

| Provider | `UPSTREAM_BASE_URL` | Provider key setting |
| --- | --- | --- |
| Groq | `https://api.groq.com/openai/v1` | `UPSTREAM_API_KEY` |
| OpenRouter | `https://openrouter.ai/api/v1` | `UPSTREAM_API_KEY` |
| Together | `https://api.together.xyz/v1` | `UPSTREAM_API_KEY` |
| DeepSeek | `https://api.deepseek.com` | `DEEPSEEK_API_KEY` |

Other providers were not tested.

To use one of these next to OpenAI or Anthropic on one proxy, give it a name in
[`EXTRA_PROVIDERS`](deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones) instead (1.16.0 or
later). Its key then goes in a variable of its own, not in one of the proxy's settings.

## What works

- **OpenAI Chat Completions**, streamed and not streamed, with tool calls. Values split across
  stream chunks are put back, and tool-call arguments still parse as JSON. Text the proxy held
  back goes out in the chunk that carries `finish_reason`. A client that did not ask for usage
  gets no usage chunk. This covers Aider and Cline, and Continue on chat completions.
- **The OpenAI Responses API (`/v1/responses`)**, streamed and not streamed. This is the API
  that Codex CLI uses, and that Continue uses for o-series and gpt-5 models. Values are put back in message text,
  refusals, reasoning summaries and reasoning text, function-call arguments, which still parse
  as JSON, custom tool input, and the `output_text` field. In a stream they are put back in the
  delta events, in the `.done` events and in the response in `response.completed`, even when a
  value is split across deltas. The proxy holds back the last characters of a delta while they
  could be the start of a value. It sends what it held as one more delta event, just before the
  event that ends that text. That extra event has no `sequence_number`. Every event the provider
  sent reaches the agent in the same order, with its own `sequence_number`. With
  `ENABLE_RESPONSE_PII_REDACTION` off (the default), a stream with nothing to put back reaches
  the agent byte for byte. One delta event with more than 65,536 characters of text ends the
  stream with an error event, as on chat completions. 1.8.0 passed such an event on without
  restoring it.
- **The Anthropic Messages API, for Claude Code and the Anthropic SDKs.** A request to
  `/v1/messages` or `/v1/messages/count_tokens` reaches the provider as the agent sent it, with
  only the detected values replaced. That holds for system blocks with `cache_control`, tools,
  tool calls and tool results, images, documents, thinking blocks with their signatures,
  `redacted_thinking` blocks and `metadata`. With `ENABLE_CANARY_TRIPWIRE` on, the canary is also
  added to the end of the top-level `system` prompt. The reply keeps the Anthropic shape, streamed
  and not streamed, and values are put back in text, tool-call input, thinking and citations. In a
  citation, `cited_text`, `document_title`, `title` and the `source` of a search result are restored.
  In a stream, `url` and the other fields of a citation are passed on as the provider sent them. The
  character offsets (`start_char_index`, `end_char_index`) count characters of the document as the
  provider saw it, with stand-ins in it, so they may not match the agent's own text when a value in
  the document was replaced. This works with `UPSTREAM_BASE_URL=https://api.anthropic.com` and with
  another Anthropic-format gateway as the upstream.
- **The Gemini native API and the Ollama native API**, streamed and not streamed. On
  `.../models/<model>:generateContent` and `:streamGenerateContent`, values are put back in
  candidate text and thought text, in the strings of `functionCall.args` and
  `functionResponse.response`, and in `executableCode.code` and `codeExecutionResult.output`. On
  `/api/chat` and `/api/generate`, they are put back in `message.content`, `message.thinking`,
  `response`, `thinking` and the strings of `tool_calls[].function.arguments`. A Gemini stream
  with `alt=sse` and an Ollama stream reach the agent as they arrive. A value split across
  chunks comes back whole: the proxy holds back the last characters while they could be the
  start of a value, and sends them in the chunk that ends the text, or in one extra chunk just
  before it. A Gemini stream without `alt=sse` (one JSON array) is read whole and restored the
  same way. When the request carried no values and `ENABLE_RESPONSE_PII_REDACTION` is off (the
  default), a stream reaches the agent byte for byte. When it carried values, the text is the
  same, but a piece of it may arrive in a later chunk, because the proxy held it back. A stream
  that fails ends with one error the SDK raises: a Gemini error object, or an Ollama
  `{"error": ...}` line, and any held text is sent before it.
- **Every field of a reply that is not streamed.** For every provider, Cohere and Bedrock
  included, values are put back in every string of a successful JSON reply: citations,
  server tool results, a field the provider adds next. A thinking `signature`,
  `thoughtSignature`, `encrypted_content`, `redacted_thinking` data, encrypted reasoning, a
  citation's `encrypted_index` and Bedrock's reasoning `signature` and `redactedContent` go back
  exactly as the provider sent them; a tool argument with one of these names is restored. A
  string that is JSON text gets the values escaped for JSON, so it still parses, except with
  `STATELESS_CRYPTO`. [Limitations](limitations.md) lists the exceptions.
- **Credentials for Anthropic.** With the upstream at `api.anthropic.com`, the proxy sends the
  provider key in `x-api-key`, whichever header the agent used, except on a
  `/v1/chat/completions` request that it does not convert. An `anthropic-version` header
  from the agent is kept; `ANTHROPIC_API_VERSION` fills it in when the agent sent none.
- **Credentials for Gemini and Azure OpenAI.** On the Gemini API the proxy sends the provider key
  in `x-goog-api-key`, and on Azure OpenAI in `api-key`, also on the `/openai/` paths of an
  Azure AI Foundry host (`*.services.ai.azure.com`). A client key is read from
  `X-Shield-Virtual-Key` when it has a value, and otherwise from `Authorization`, `x-api-key`,
  `x-goog-api-key` or `api-key`, on the provider routes and on `/v1/guard/*`. A browser's CORS
  preflight may name the last four. See `UPSTREAM_KEY_HEADER`.
- **google-genai with its default settings.** Point `base_url` at the proxy. The default
  `api_version` (`v1`) and `api_version="v1beta"` both work: on a Gemini upstream, a Gemini API
  call (`:generateContent`, `:streamGenerateContent`, `:countTokens`, `:embedContent`,
  `:batchEmbedContents`, and `/models` list and get) keeps the version the client sent.
- **Streams on `/v1/messages` and `/v1/responses` are not refused.** With FinOps metering on,
  the proxy adds `stream_options` only to OpenAI completions requests, so the provider does not
  reject these streams for an unknown field.
- **Rate-limit replies reach the agent as the provider sent them.** On a 429 or 529 the proxy
  passes on `retry-after`, `x-should-retry`, the `x-ratelimit-*` and `anthropic-ratelimit-*`
  headers and the provider's `request-id`, keeps the provider's error `type`, and does not
  retry the provider itself. The message starts with `Upstream provider answered HTTP 429:`.
  The provider's `x-request-id` comes back as `X-Upstream-Request-ID`, because
  `X-Request-ID` is the proxy's own id, the one in its audit log.

## What does not work yet

- **Gemini native and Ollama native streams keep some fields as sent.** In a stream, grounding
  data, citations, `logprobsResult` and a Gemini function call streamed in parts (`partialArgs`)
  are passed on without restoring. With `ENABLE_WATERMARKING` on, no watermark is added to these
  replies. An error the proxy answers itself on these routes
  (401, 413, 502, a provider error) has the OpenAI error shape; the SDKs still raise on its status.
- **Some Anthropic stream blocks keep the stand-in.** In a stream, the results of server tools (web
  search, web fetch, code execution), MCP tool results and `stop_sequence` are passed on as the
  provider sent them. A reply that is not streamed has them restored.
- **Only some query parameters are forwarded.** The built-in names, such as `?beta=true`, `?limit=` and
  `?after=`, reach the provider when the value has the shape the name implies, so a list call that pages
  with `after=` gets the next page. Any other name is dropped unless you add it with
  `QUERY_FORWARD_ALLOW`. A parameter whose value holds personal data or a known key format is dropped,
  and the audit log records its name and the reason. `QUERY_FORWARD=none` drops the whole query. See
  [URL query](features/data-protection-pii-redaction/request-field-coverage.md#url-query).
- **A Gemini key sent as `?key=` is not used.** The proxy does not read it as a key and does not
  forward it. Send the key in the `x-goog-api-key` header. google-genai and Google's other SDKs
  do this by default.
- **Values in the system prompt are replaced one way.** The provider gets the stand-in, and if
  the model repeats it, the agent sees the stand-in, not your value. This is on purpose: the
  system prompt is treated as the application's own text, not the user's.
  `SYSTEM_PROMPT_VALUES=restore` gives your value back. With it, the end user can get back any
  value that stands in the system prompt, a key or password included. See
  [values of a system prompt](features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-system-prompt).
- **Bare hashes in tool results are replaced as secrets.** A bare hex string such as a commit hash on its own, as in `git log --format='%H %h'`, is replaced: many keys are bare hex. A hash that the same request already sends as `commit <hash>`, or in another of these shapes, before that place is sent unchanged where it stands alone too, unless a key-like word is near it or it was replaced before. After `git log --oneline`, which shows only the first characters, the whole hash is still replaced, and the model can say that the two differ. With `SYNTAX_HASHES=redact`, hashes in their own syntax are replaced too. Every replacement comes back in the reply, also when the model writes only the first seven or more characters of a hash: a key or token replacement no longer takes the space and the digit after it. In synthetic mode the stand-in is other hex digits of the same length and letter case, so the model reads a hash, not an AWS key id.
- **Thinking the proxy no longer knows is left out when Claude refuses it.** An agent sends the model's
  thinking back on the next turn, and it goes out as the model wrote it, made-up values included. Earlier
  messages go out as they did before too. After a restart of the proxy that can fail, because without Redis
  the proxy forgets what it sent. Claude's newer models then refuse the request. The proxy sends it once
  more without the earlier thinking, so the session goes on.
- **A claude.ai login works with `llm-shield-proxy agent claude`, not with a proxy you start
  yourself on its default settings.** That proxy needs an API key. The command turns on
  [`ANTHROPIC_LOGIN_PASSTHROUGH`](deployment.md#security--authentication) for its run. A ChatGPT login
  in Codex CLI is not used: give the command `OPENAI_API_KEY`.
- **Multipart uploads are refused.** A `multipart/form-data` request, such as a file upload to
  `/v1/files`, answers HTTP 400 `multipart_not_supported`, and nothing reaches the provider.
- **Gemini file uploads are refused.** google-genai `files.upload`, a request to an upload path
  such as `/upload/v1beta/files` and a request with an `x-goog-upload-*` header answer HTTP 400
  `invalid_request_error`, and nothing reaches the provider. Google answers an upload's first
  request with an address on its own host, and the client sends the file there directly, past
  the proxy; earlier versions passed that address on. To use a file anyway, upload it with a
  client that connects to Google directly, with an API key of the same Google project as the
  proxy's key (the file then reaches Google unscanned), and name its `uri` in the request you
  send through the proxy.
- **FinOps metering counts tokens, not money.** The tokens of these agents are counted for each
  proxy key and model, streamed or not. There is no price, budget or spending cap. A reply you
  stop early counts what the provider had reported until then: with Esc in Claude Code that is
  the input and almost none of the output, in Codex usually nothing. Not counted: Claude on Vertex AI,
  Bedrock's own routes, a Responses API reply fetched later (background mode), and the tokens
  Anthropic spends on compacting a conversation on its side. Through the Envoy listener, only
  streamed OpenAI and Anthropic replies are counted. See
  [FinOps stream_options injection](features/ultra-low-latency-streaming-traffic-engineering/automatic-finops-stream-options-injection.md).

## Added time

The proxy scans the whole request on every turn. A coding agent sends its whole conversation
on every turn, so the time the proxy adds grows with the length of the session.

With `SCAN_CACHE_ENABLED=true` and an `X-Session-ID` header on each request, the proxy scans
a string only the first time the session sends it, so later turns cost less. The provider
receives the same bytes as without the cache. See `SCAN_CACHE_ENABLED` in
[Deployment](deployment.md).

Measured on one laptop (Windows, Python 3.14, other programs running, so the numbers move
from run to run). To reproduce, run `python benchmarks/scan_cache_latency.py --messages 200`
(or `800`). It builds a synthetic history, sends it as a growing session with the cache off and
then on, and checks that both runs give the same bytes. Each turn adds two messages and sends
the whole history. The figures are the median of the last ten turns of an eleven-turn run. The
raw results are in `benchmarks/scan_cache_latency/results-200.json` and `results-800.json`.

| History | Request body | Cache off, per turn | Cache on, per turn |
| --- | --- | --- | --- |
| 200 messages | 208 KiB | 113 ms | 23 ms |
| 800 messages | 806 KiB | 520 ms | 82 ms |

The first turn of a session costs the same as without the cache. The gain is larger when the
NER model is on, which these runs did not load.

### How to check that it works

Send `X-Session-ID` on every request, then watch these on `/metrics`:

- `llm_shield_scan_cache_hits_total` should grow on every turn after the first. The
  `hits / (hits + misses)` ratio of a long session should be above 0.9.
- `llm_shield_scan_cache_misses_total` grows by the number of new strings on each turn.
- `llm_shield_scan_cache_stores_skipped_total{reason}` with `reload`, `incomplete`, `too_large`,
  `mismatch` or `offset`. A steady rate means strings are scanned but not kept.
- `llm_shield_scan_cache_evictions_total{reason}` with `size` or `expired`. A high `size` rate
  means `SCAN_CACHE_MAX_BYTES` is too small for the sessions in use.
- `llm_shield_scan_cache_bytes` and `llm_shield_scan_cache_entries` are the current size.

With the cache off, or without `X-Session-ID`, all of them stay at zero. The labels are fixed
reason names. No session id, key or text is ever a label.

## Settings that bring back 1.8.0 behaviour

| Setting | Default | Set to `true` to |
| --- | --- | --- |
| `ANTHROPIC_ADAPTER_ALL_ROUTES` | `false` | Convert every request bound for an Anthropic host from the OpenAI format, and answer in the OpenAI shape, as 1.8.0 did. A native `/v1/messages` request then loses its tools, system blocks and other Messages fields. |
| `RETRY_ON_RATE_LIMIT` | `false` | Retry a provider 429 or 529 inside the proxy up to `MAX_RETRIES` times, as 1.8.0 did. Each wait is at least the provider's `retry-after`. |
| `UPSTREAM_ERROR_GENERIC_TYPE` | `false` | Answer every relayed provider error with type `upstream_error` and the HTTP status as its code, as 1.8.0 did. |
| `HIDE_UPSTREAM_RATE_LIMIT_HEADERS` | `false` | Drop the provider's retry and rate-limit headers from error replies, as 1.8.0 did. |
| `FINOPS_STREAM_OPTIONS_ALL_ROUTES` | `false` | Add `stream_options.include_usage` to every streamed request, as 1.8.0 did. Anthropic-format and Responses API providers may then refuse streamed requests. |

See [Deployment](deployment.md) and [Limitations](limitations.md).
