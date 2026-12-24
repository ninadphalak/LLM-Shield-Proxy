---
slug: coding-agents-env-files
title: "How to keep .env secrets out of Claude Code and Codex requests"
description: Block the .env file, see which of your variables a local proxy replaces, run the agent through it, and check in the log that it worked.
authors: [ninad]
tags: [coding-agents]
date: 2027-01-05
---

At the end of this article, Claude Code or Codex CLI runs through a small proxy on your machine. The
proxy replaces the passwords and keys that it recognises before a request leaves. You also have a list
of your own variable names that it misses, and a log line that shows what it replaced.

{/* truncate */}

You need this because a coding agent runs as you, so it can open the files that you can open. When it
reads a file, the content becomes part of the conversation, and the conversation goes to the model
provider. If that file is `.env`, your database password goes with it. The agent sends the
conversation again on every turn, so the password goes again too.

The commands are for bash. They use LLM-Shield-Proxy 1.13.0, the open-source project behind this site.

## 1. Keep real values out of the project

This step matters most, because no detector finds everything.

- Put only development values in the project's `.env`. Keep production keys in a secret store.
- Give each development key the smallest rights that work, so that a leaked one does little harm.
- Tell the agent not to open the file, if it has such a rule.

In Claude Code, the rule goes in `.claude/settings.json`:

```json
{
  "permissions": {
    "deny": ["Read(.env)", "Read(.env.*)"]
  }
}
```

The [permissions page](https://code.claude.com/docs/en/permissions) of Claude Code explains the rule. We
read it on 24 December 2026 and did not test the rule ourselves. According to that page:

- A file name without a folder matches at any depth, so these two lines also cover subfolders.
- The rule stops the agent's own file tools, and commands that it recognises, such as `cat`.
- A command such as `grep -r pattern .`, or a script that opens the file itself, can still read the file.
- A `.claudeignore` file has no effect.

Other agents have their own rules, so read the page for yours.

## 2. See which lines would be replaced

The next steps cover the case where the agent reads a secret anyway. A proxy between the agent and
the provider can replace the values that it recognises.

Before you rely on that, test it on the names you use. Make an empty folder and write a file called
`sample.env`. Copy the variable names from your own `.env` and invent the values:

```text title="sample.env"
DB_PASSWORD=Winter2025!
DATABASE_URL=postgres://app:Harbor-7-Lime@db.internal:5432/shop
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
JWT_SECRET=9f2c7e41b8d05a6338ce19f47ab0d25e
DB_CRED=Autumn-Rain-44
LOGIN_PIN=4821
```

Then run:

```bash
pip install "llm-shield-proxy>=1.13.0"
llm-shield-proxy redact < sample.env
```

The `redact` command starts no server and needs no key. It prints the text as the provider would receive
it, and below that a table of what it found. The made-up values are different on each run:

```text
DB_PASSWORD=ref_cmkg76ra4mjy
DATABASE_URL=postgres://app:wjackson@example.com:5432/shop
AWS_ACCESS_KEY_ID=AKIA<16 made-up characters>
JWT_SECRET=1e626e171a69693ff25dcbe4a18b3291
DB_CRED=Autumn-Rain-44
LOGIN_PIN=4821
```

Read it line by line. Four values were replaced. In the second line the host name changed as well,
because the end of the password, the `@` and the host together look like an email address.

The last two lines went through unchanged. The proxy finds a password mostly by the word before it, and
neither `CRED` nor `PIN` is a word it knows. You can fix this in two ways:

- Rename the variable. `DB_CRED_PASSWORD=Autumn-Rain-44` is replaced.
- Add a [custom rule](/docs/features/data-protection-pii-redaction/bring-your-own-regex-byor-custom-rules)
  for values that have a fixed shape.

## 3. Run the agent through the proxy

For Claude Code and Codex CLI, one command starts the proxy on your machine, opens the agent through it,
and stops the proxy when the agent exits:

```bash
export ANTHROPIC_API_KEY=your-anthropic-key
llm-shield-proxy agent --proxy-log proxy.log claude
```

For Codex CLI, set `OPENAI_API_KEY` and end the command with `codex`.

You need an API key from the provider. A claude.ai login does not work through the proxy. The key goes
to the proxy, and the command removes it from the environment that the agent gets.

To see the plan first, add `--dry-run` before the agent's name. It prints what would run and starts
nothing. For Aider, Continue and Cline, start the proxy yourself and use the
[tested settings](/docs/coding-agents#tested-recipes).

When the model repeats a stand-in in its answer or in a tool call, the proxy puts the real value back
before the agent sees it. So an edit to the file can still contain the right password.

There is one exception. If the model changes a URL that holds a replaced value, the proxy does not put
the value back into it. In our test, the reply had a new port in the `DATABASE_URL` line, and the agent
received this:

```text
DATABASE_URL=postgres://app:[EMAIL_REDACTED]:6543/shop
```

A URL that comes back unchanged keeps its password. So edit connection strings yourself, or check them
before you save.

## 4. Check that it worked

In the folder with `sample.env`, ask the agent to read that file and explain it. Close the agent, and
search the log:

```bash
grep -o '"entity_breakdown": {[^}]*}' proxy.log
```

Each line belongs to one request and shows how many values of each type were replaced. For the file
above, look for a line that includes at least these:

```text
"entity_breakdown": {"AWS_API_KEY": 1, "EMAIL": 1, "PASSWORD": 1, "SECRET_KEY": 1}
```

This line comes from a run in which a small script took the place of the agent. A real agent sends more
than your file, so your numbers can be higher. If you see no such line, the agent did not read the file,
or its requests did not pass through the proxy.

The log holds types and counts, never the values. It therefore cannot show you what was missed. For that,
go back to step 2 with more of your own variable names.

## Limits

- **Secrets without a clue.** "My password is hunter2" in a sentence is sent as written. So is a
  password after a label that the proxy does not know, as you saw above.
- **Other connections.** Only the model requests go through the proxy. Telemetry, update checks and MCP
  servers that the agent contacts are not changed.
- **What the agent does on your machine.** It still sees the real file, and the commands it runs can use
  the real values.
- **Cursor's own chat.** Cursor's [data use page](https://cursor.com/data-use), read on 24 December 2026,
  says that requests go through its backend, also with your own API key, and that the final prompt is
  built there. So Cursor receives the real values before this proxy can replace them.
- **Some harmless text is replaced.** A bare commit hash looks like a key, so the model sees another hash
  in its place.

The full list is on the [limitations page](/docs/limitations), and the state of each agent is on the
[coding agents page](/docs/coding-agents).

If an agent has already read a real key, do not wait for any of this. Replace that key now.

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented values only.
