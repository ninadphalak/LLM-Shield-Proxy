---
slug: /cli
title: Command line
sidebar_label: Command line
description: Every llm-shield-proxy command, including demo and redact, which show a redaction on your machine with no provider key.
---

# Command line

`llm-shield-proxy` with no subcommand starts the proxy. `llm-shield-proxy --help` lists the
server options and the subcommands below. Each subcommand has its own `--help`.

## Start the proxy

```bash
llm-shield-proxy --host 127.0.0.1 --port 8000
```

The options are `--host`, `--port`, `--workers`, `--reload`, `--log-level`, and the TLS files
(`--tls-cert-file`, `--tls-key-file`, `--client-ca-file`, `--ca-bundle-file`). Everything else
is a setting: see [Deployment configuration](deployment.md).

At start-up the proxy logs a short summary at INFO level. It says where the proxy listens, the
provider URL it forwards to, how many client keys it accepts, whether a provider key is set
(yes or no, never the key), which detector tiers are on, whether names are detected, how many
custom patterns it loaded, and which settings files it read. The URL never shows a user name,
password, query or long path part, which could hold a key. A URL that is not `http://` or
`https://` with a host is not shown at all.

## demo

```bash
llm-shield-proxy demo
llm-shield-proxy demo --stream
llm-shield-proxy demo --text "Send the invoice to ana@example.com"
llm-shield-proxy demo --json
```

Starts the proxy and a stub model provider inside one process on `127.0.0.1`, on free ports,
and sends one chat request through the proxy over HTTP, as your application would. It prints
what your app sent, what the provider received and what your app got back, then one line per
value with its type, the time the proxy added (the median of 5 requests), and where to go next.

- It uses the built-in default settings, not the environment or the settings files in the
  folder, so it shows what a new install catches. People's names are not caught by default:
  the name model is off. The demo says so in one line.
- It needs no key, sends nothing off your machine, and writes files only to a temporary
  folder, which it removes at the end.
- `--text` sends your own sentence (up to 20,000 characters). `--stream` asks for a streamed
  reply. `--json` prints one JSON object.
- Exit status 0 means every value in the sample was absent from what the provider received
  and present in what your app got back. 1 means at least one was not. 2 means the demo could
  not run. So `llm-shield-proxy demo` with no `--text` also works as a smoke test of an
  install. With `--text`, exit status 0 covers only the values the default settings found: a
  value they miss is sent unchanged and does not fail the check.

## redact

```bash
llm-shield-proxy redact "Call me at 415-555-0123"
echo "Call me at 415-555-0123" | llm-shield-proxy redact
llm-shield-proxy redact --json "Call me at 415-555-0123"
```

Prints the text as the provider would receive it, then a table of what was found: the type
and how many. It runs the proxy's own redaction call with the profile a client key without its
own profile gets, and the settings the proxy would read when started from this folder, so
custom patterns show. It starts no server, needs no key and logs no value. With no text it
reads standard input (up to 20,000 characters). `--json` prints one JSON object with `text`,
`found` and `names_detected`.

## agent

```bash
llm-shield-proxy agent claude
llm-shield-proxy agent codex exec "explain this repo"
llm-shield-proxy agent gemini -p "explain this repo"
llm-shield-proxy agent --dry-run claude
```

Starts the proxy on a free local port, runs Claude Code, Codex CLI or Gemini CLI through it, and stops the
proxy when the agent exits. Everything after the agent name goes to the agent unchanged. It
needs your provider key (`ANTHROPIC_API_KEY` for Claude Code, `OPENAI_API_KEY` for Codex CLI,
`GEMINI_API_KEY` for Gemini CLI). With no
key set, Claude Code uses [its own claude.ai login](coding-agents.md#with-a-claudeai-login).
Gemini CLI does not work with a Google login. `agent gemini` and the claude.ai login need version 1.16.0 or
later.
`--dry-run` prints what it would run without starting anything. See
[Coding agents](coding-agents.md#one-command-for-claude-code-and-codex-cli).

## check-policies

```bash
llm-shield-proxy check-policies policies.yaml
llm-shield-proxy check-policies
```

From 1.14.0. Reads a [policies file](policies.md) with the function that the proxy's start uses, and
says whether the start would accept it. With no file name it reads the file at `POLICIES_FILE_PATH`
(default `policies.yaml` in the working folder). It starts no server, opens no connection and needs
no provider key. Its output never shows a client key or a wrong value from the file.

- Exit status 0: the start accepts the file. The output is `OK:` with the path, then one line for
  each warning.
- Exit status 2: the start would refuse the file, and the line on standard error is the one the
  start gives. A path with no file also gives 2, also where the start would go on without a file.

The command reads the environment, `.env` and `config.yaml` as the proxy does when started from this
folder. Two settings change the answer, so give them the values that the proxy has:
`SHIELD_FAILURE_MODE` (see [start-up checks](policies.md#start-up-checks)), and
`SHIELD_WATERMARK_SECRET` when a role uses the `HMAC` masking mode. In CI, any text for that secret
is enough, because only its presence is checked.

A role with `DOCUMENT_SCAN` on needs the PDF reader. If it is not installed where you run the check,
a line says so, and the exit status stays 0. The other start-up checks, such as provider URLs and
certificates, are not part of this command.

## delete-values

```bash
export LLM_SHIELD_PROXY_API_KEY=sk-my-client-key
llm-shield-proxy delete-values --session-id chat-42
llm-shield-proxy delete-values --response-id resp_abc123
```

From 1.18.0. Asks a running proxy to delete the real values that it stores to restore replies, before their
time is up. `--session-id` is the `X-Session-ID` that the application sent. `--response-id` is the id
of the last reply of an OpenAI Responses conversation without a session id: the values of the turns
before it go too. You can give both. [What is deleted and what is
not](features/data-protection-pii-redaction/stateless-redis-ttl-vault.md#delete-stored-values-early)
has the detail.

- The proxy deletes only what the same client key stored. The command reads the key from
  `LLM_SHIELD_PROXY_API_KEY`, or from the variable that you name with `--key-env`.
- `--url` is the proxy's address, `http://127.0.0.1:8000` by default. `--json` prints the answer as JSON.
- Exit status 0: deleted. 1: nothing was stored under an id you gave. 2: the proxy refused or did
  not answer.

## Other subcommands

| Subcommand | What it does | More |
| :--- | :--- | :--- |
| `benchmark` | Runs the local in-process conformance profile. | [Conformance](conformance/index.md) |
| `assess` | Offline, aggregate-only pilot assessment of a traffic file. | [Pilot assessment](guides/pilot-assessment.md) |
| `audit-verify` | Verifies an audit log: one file, or all files of a rotated log. | [Immutable retention](immutable-retention.md) |
| `audit-checkpoint` | Checkpoints and signs closed audit chains. | [Immutable retention](immutable-retention.md) |
| `audit-checkpoint-verify` | Verifies a signed checkpoint, and the log files it covers. | [Immutable retention](immutable-retention.md) |
| `compliance-report` | Builds a compliance evidence pack. | [Compliance pack](features/enterprise-auditing-compliance/compliance-pack-cli-export.md) |
| `subscribe` | Signs up for security announcements by email (from 1.13.0). It asks first. | [Security announcements](security-announcements.md) |
| `adopters` | Says how to add yourself to the list of users. | [Who runs it](adopters.md) |
