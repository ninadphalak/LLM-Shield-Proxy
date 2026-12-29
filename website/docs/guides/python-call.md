---
slug: /guides/python-call
title: Redact and restore from Python, without a server
sidebar_label: Python call
description: Use LLM-Shield-Proxy as a Python library. Redact a text, send it to a model yourself, and restore the real values in the reply, streamed or not. No server, key or settings.
---

# Redact and restore from Python, without a server

Use this in a notebook, a batch job or a component of a framework, when your code calls the model itself
and a server is one thing too many. It needs Python 3.11 or later and a version of `llm-shield-proxy` after 1.16.0.

```bash
pip install llm-shield-proxy
```

```python
from llm_shield_proxy import Shield

shield = Shield()
sent = shield.redact("Write to jane.doe@example.com")
print(sent)

reply = f"Done: {sent}"  # your own model call goes here
print(shield.restore(reply))
```

This printed the following. The made-up address differs from run to run.

```text
Write to sara35@example.com
Done: Write to jane.doe@example.com
```

`redact` finds the same values as the proxy does with its default settings. Nothing is sent anywhere. It
needs no key, and takes no setting from the environment or a file. The first `Shield()` in a process takes a few seconds, because it
loads the detectors. The next ones are quick.

**Names of people are not replaced,** and detection is not complete. Read the
[limitations](../limitations.md) before you rely on it.

## One object for each conversation

A value keeps its stand-in for as long as the object lives, so call `redact` on each new message of the
conversation with the same object. Two objects share nothing: one cannot restore what the other replaced.
Make a new one for each conversation, person or document.

The real values are kept in the memory of your process, as plain text, until the object is gone. They
cannot be saved, so a reply that arrives after a restart cannot be restored.

## A streamed reply

A stand-in can arrive cut in two. A restorer holds back the end of a piece until it is clear what it is.

```python
from llm_shield_proxy import Shield

shield = Shield()
sent = shield.redact("Write to jane.doe@example.com")
pieces = ["Done: ", sent[:15], sent[15:], "."]  # the pieces your model call gives you

restorer = shield.stream_restorer()
for piece in pieces:
    print(restorer.feed(piece), end="")
print(restorer.finish())
```

Always print what `finish()` returns, also when the reply stopped early. Make a new restorer for each reply.

## In async code and in threads

The calls use the processor and do not wait for anything, so there is no async version. In an event loop, run
them in a thread, or a long text holds up everything else. Threads can share one object; their calls take turns.

```python
import asyncio

from llm_shield_proxy import Shield


async def main():
    shield = await asyncio.to_thread(Shield)
    sent = await asyncio.to_thread(shield.redact, "Write to jane.doe@example.com")
    print(await asyncio.to_thread(shield.restore, f"Done: {sent}"))


asyncio.run(main())
```

In a notebook, which already runs an event loop, call `shield.redact(text)` directly.

## Also replace what the model writes itself

`Shield(profile="strict")` replaces personal data in the reply that was not in your text with a marker such as
`[EMAIL_REDACTED]`. A value that the model rephrased can be removed too. A streamed reply arrives later,
because more of it is held back.

```python
from llm_shield_proxy import Shield

shield = Shield(profile="strict")
sent = shield.redact("Write to jane.doe@example.com")
print(shield.restore(f"{sent} and to bob@example.org"))
```

This prints `Write to jane.doe@example.com and to [EMAIL_REDACTED]`. `Shield(profile="permissive")` is accepted
as well. For a plain text it does the same as the default, `balanced`. The other things these
[profiles](../deployment.md#how-strict-profiles) decide belong to the proxy.

## What it does not cover

`redact` takes one text. For the following, use [the proxy](../proxy.md):

- The structure of a chat request: roles, tool calls and their arguments, attached files. If you turn a request
  into JSON text and redact that, ids and names of tools can be changed too.
- The rule for system prompts. The proxy does not restore a value of a system prompt in the reply. `Shield` does
  not know where a text comes from, so it restores every value it replaced.
- Names of people, your own patterns, the list of values to leave alone, and every other setting.
- Audit records, limits for each key, and conversations shared by several processes.

If your code is not in Python, or needs these settings for plain texts, call the
[guard API](../deployment.md#guard-api) of a running proxy.

Some limits of `Shield` itself:

- The returned text can differ from yours in more than the replaced values. A text in which a value is found comes back
  normalised (Unicode NFKC): in Chinese text, for example, a full-width comma or exclamation mark becomes `,` or `!`.
  Invisible characters such as zero-width spaces are removed. `restore` does not undo these changes.
- One call takes at most 10,485,760 characters. A longer text raises `ValueError`. After any error, do not send
  the original text instead.
- A stand-in that the model changed, for example by translating it, is not restored.
- In a URL that was not in your text, a value is not filled in. It shows as a marker.
- The address of a Markdown image that holds a value comes back as `[IMAGE_EXFILTRATION_BLOCKED]`, also when the
  image was in your own text. Loading such an image would send the value to its server.
- Do not use it in the process that runs the proxy. After a `Shield()`, the proxy refuses to start there.
