---
slug: coding-agent-printed-an-api-key
title: "A coding agent printed your API key: where it is now and what to do"
description: Replace the key first, then find the files on your machine that hold it with one search command, then stop the next key before it leaves.
authors: [ninad]
tags: [coding-agents]
date: 2027-01-21
---

At the end of this article the exposed key no longer works, and you know which files on your machine
still hold it. You also know where to read how long the model provider keeps it, and how to stop the next one.

{/* truncate */}

The commands are for bash on Linux or macOS. On Windows, use Git Bash. We ran them there, on a folder with
invented files.

## 1. Replace the key first

Do this before you look for copies. You may not find every copy, and a key that is switched off is harmless
in all of them.

1. Create a new key at the service that issued the old one.
2. Put the new key where your application reads it. Do it yourself, not through the agent.
3. Revoke the old key. If it can spend money or reach production data, revoke it before you create the new one,
   and accept the interruption.
4. Look at the service's usage or access log for calls that you did not make.

Then close the agent's conversation and start a new one. An agent sends the earlier conversation again with
each turn, so the old key would go out again too.

## 2. Know where the key went

**To the model provider.** The model reads a command's output because the agent sends it. So the key went to
the provider as part of the conversation. Its own page says how long it is kept and when that differs:

- Anthropic: [API and business accounts](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data),
  or [personal accounts](https://privacy.claude.com/en/articles/10023548-how-long-do-you-store-my-data)
- OpenAI: [API](https://developers.openai.com/api/docs/guides/your-data), or
  [ChatGPT accounts](https://help.openai.com/en/articles/8983778-chat-and-file-retention-in-chatgpt)

**To your own disk.** Check each of these places:

| Place | What to know |
| --- | --- |
| Claude Code | Its documentation says that a credential printed by a command [is written to the transcript](https://code.claude.com/docs/en/claude-directory#plaintext-storage), in plain text, under `~/.claude/projects/`. |
| Codex CLI | It saves transcripts [under `~/.codex`](https://developers.openai.com/codex/config-advanced#history-persistence) by default. |
| Aider | Its chat history is [`.aider.chat.history.md`](https://aider.chat/docs/config/options.html#history-files) by default. |
| Another agent | Search its documentation for "history" or "transcript". |
| Shell history | It holds the key if you typed or pasted it into a command. |
| Terminal | The scrollback holds the output until you clear it or close the window. Some terminals also write a log file. |
| Editor | VS Code's [local history](https://code.visualstudio.com/docs/editing/userinterface) keeps full copies of files that you saved. |
| Git | A commit keeps the key after you delete the file. |
| CI logs | They hold the key if the agent ran in a CI job. |

## 3. Search without printing the key

This command asks for the start of the key, does not show what you type, and prints only file names. The key
therefore does not land in your shell history or on the screen again.

Bash writes its history when a terminal closes. Run `history -a` in each open terminal first. Then go to your
project folder, save this as `find-key.sh`, and run `bash find-key.sh`:

```bash title="find-key.sh"
printf 'First 12 characters of the key: '; read -rs START; echo
if [ ${#START} -ge 8 ]; then
  grep -rlF -e "$START" ~/.claude ~/.codex ~/.bash_history ~/.zsh_history \
    ~/.config/Code/User . 2>/dev/null
  git log --all --oneline -S"$START" 2>/dev/null
fi
```

- Many keys begin with a fixed label that is the same for everyone. Type enough characters to go past it.
- The dot means the current folder. The search also lists the file that the key came from, if it is there.
- `~/.config/Code/User` is VS Code's [user folder](https://code.visualstudio.com/docs/configure/settings) on
  Linux. On macOS, change it to `~/Library/Application\ Support/Code/User`, and on Windows to
  `"$APPDATA/Code/User"`.
- Add the log folder of your terminal, if it has one. Download the CI log into the project folder first.

We made a false home folder with an invented key, `pk_demo_7Qm2Xv9Lr4Tz8Wb3Nc6Yd1Kf`, in three files and one
old commit. The output, with the folder shortened, was:

```text
First 12 characters of the key:
~/.claude/projects/-home-ana-shop/0b7e.jsonl
~/.bash_history
./ci-log.txt
47274db remove settings
1116d7b add settings
```

The last two lines are the commits that removed and added the key.

An empty result does not prove that there is no copy. The search misses compressed files, backups, synced
folders, and a key that was split over two lines.

## 4. Remove the copies

With the old key revoked, this step is tidying. It still helps, because the same files can hold other secrets.

- For Claude Code, `claude purge` deletes the data it holds for one project, says
  [its documentation](https://code.claude.com/docs/en/claude-directory#clear-local-data). It shows a plan and
  asks first. We did not run it. You lose the saved conversations of that project.
- For other tools, delete the file or the lines that the search listed.
- On GitHub Actions, a person with write access can
  [delete the logs of a run](https://docs.github.com/en/actions/how-tos/monitor-workflows/use-workflow-run-logs#deleting-logs).

## 5. Stop the next key

An [earlier article](/articles/coding-agents-env-files) shows how to tell an agent not to open `.env`, and how
to see which of your own variable names a proxy recognises. It also has the one command that runs Claude Code
or Codex CLI through that proxy.

A rule about files does not help when a command prints a key. A proxy works at a later point: it replaces
the keys that it recognises in the request, before the request leaves your machine.

You can see this with no real provider. This small server takes the provider's place and prints what it receives:

```python title="recorder.py"
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Recorder(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        for message in json.loads(body)["messages"]:
            print(json.dumps(message), flush=True)
        reply = json.dumps({"id": "stub", "choices": []}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


HTTPServer(("127.0.0.1", 8180), Recorder).serve_forever()
```

Run `python recorder.py` in one terminal. In a second one, start LLM-Shield-Proxy, the open-source project
behind this site:

```bash
pip install "llm-shield-proxy==1.15.0"
export VALID_VIRTUAL_KEYS=sk-local-test
export UPSTREAM_BASE_URL=http://127.0.0.1:8180
export UPSTREAM_API_KEY=not-a-real-key
llm-shield-proxy --host 127.0.0.1 --port 8181
```

In a third, send a conversation in which a tool has just printed the invented key:

```bash
curl -s http://127.0.0.1:8181/v1/chat/completions \
  -H "Authorization: Bearer sk-local-test" \
  -H "Content-Type: application/json" \
  -d '{"model": "test-model", "messages": [
    {"role": "user", "content": "Why does the payment call fail?"},
    {"role": "assistant", "content": null, "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "shell", "arguments": "{\"command\": \"cat settings.env\"}"}}]},
    {"role": "tool", "tool_call_id": "call_1", "content": "PAYMENTS_API_KEY=pk_demo_7Qm2Xv9Lr4Tz8Wb3Nc6Yd1Kf"}]}'
```

The last line in the first terminal is what the provider would have received:

```text
{"role": "tool", "tool_call_id": "call_1", "content": "PAYMENTS_API_KEY=AKIA<16 made-up characters>"}
```

The key is gone, and a made-up one is in its place. Press Ctrl-C in both terminals to stop them.

## Limits

- **The proxy does not clean your disk.** The agent still sees the real key, so its transcript, your terminal
  and your logs still hold it. Steps 1 to 4 stay necessary.
- **It does not act on the past.** A key that was already sent stays sent.
- **It does not recognise every key.** A secret with no known shape and no telling word near it can pass. Names
  of people are not replaced by default. See the [limitations page](/docs/limitations).
- **It sees only the model requests** that you send through it. A tool that contacts another server goes past it.

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented keys only.
