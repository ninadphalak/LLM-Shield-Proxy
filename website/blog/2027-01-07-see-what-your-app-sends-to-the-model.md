---
slug: see-what-your-app-sends-to-the-model
title: "See exactly what your application sends to the model provider"
description: A small Python server that takes the provider's place, records every request your application makes, and a list of what to look for.
authors: [ninad]
tags: [security-review]
date: 2027-01-07
---

At the end of this article you have a file with the full body of every request that your application
sends to its model provider. It takes about ten minutes and does not touch production. You also have a
short list of what to look for in that file.

{/* truncate */}

The text a user types is only part of a request. Your code or its framework adds a system prompt,
earlier messages, tool definitions and retrieved documents. The final body is put together in memory,
so you do not see it when you read the code.

The commands are for bash. We ran everything here with version 3.76.1 of the OpenAI Python SDK and
invented data.

## 1. Start a server that records

This server takes the place of the provider. It saves each request and always answers "Noted." It needs
only Python:

```python title="recorder.py"
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

MESSAGE = {"role": "assistant", "content": "Noted."}


class Recorder(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with open("recorded.jsonl", "a", encoding="utf-8") as file:
            file.write(json.dumps({"path": self.path, "body": body}) + "\n")
        choice = {"index": 0, "finish_reason": "stop", "message": MESSAGE, "delta": MESSAGE}
        reply = json.dumps({"id": "stub", "object": "chat.completion", "created": 0,
                            "model": "stub", "choices": [choice]})
        streamed = body.get("stream")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if streamed else "application/json")
        self.end_headers()
        self.wfile.write((f"data: {reply}\n\ndata: [DONE]\n\n" if streamed else reply).encode())


HTTPServer(("127.0.0.1", 8130), Recorder).serve_forever()
```

Run it in an empty folder, and leave it running:

```bash
python recorder.py
```

## 2. Point your application at it

Use a development copy of your application, with test data. The OpenAI SDK reads its address from an
environment variable, so the code does not change. In a second terminal, run:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8130/v1
export OPENAI_API_KEY=not-a-real-key
```

If your code passes `base_url` itself, change it there. Then start your application from that terminal and use the
feature once, as a user would.

The server also records calls to other paths, such as `/v1/responses`. Its reply has the shape of a chat
completion, so your application may then stop with an error. The request is already in the file.

## 3. Read the recording

This prints the file with one field per line:

```bash
python -m json.tool --json-lines recorded.jsonl
```

We wrote a small support assistant to have something to record. The user asks "What happened with ticket
5521?", and the code adds a support ticket that a search might have found. This is the first request:

```json
{
    "path": "/v1/chat/completions",
    "body": {
        "model": "gpt-4o-mini",
        "messages": [
            {
                "role": "system",
                "content": "You are the support assistant of Example Shop. Be brief."
            },
            {
                "role": "user",
                "content": "Context:\nTicket 5521 from ana.ruiz@example.com: parcel lost, call 415-555-0123.\nConfig attached by customer: AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n\nQuestion: What happened with ticket 5521?"
            }
        ]
    }
}
```

The user typed 31 characters. The body has about 350. A customer's email address, a phone number and a
cloud key went along, and the user typed none of them.

The second request was the same call with one tool. The body then also held the tool definition
(shortened here):

```json
"tools": [
    {
        "type": "function",
        "function": {
            "name": "find_order",
            "description": "Look up an order in orders-db.internal by customer email.",
```

The third request was the next turn of the conversation. The user wrote one short sentence, and the body
held four messages (the long one is shortened here):

```json
"messages": [
    {"role": "system", "content": "You are the support assistant of Example Shop. Be brief."},
    {"role": "user", "content": "Context:\nTicket 5521 from ana.ruiz@example.com: ..."},
    {"role": "assistant", "content": "Noted."},
    {"role": "user", "content": "Thanks. Write her an apology."}
]
```

The ticket went out again, with the key in it. In an application that sends the history this way, a
value from the first turn is in every later request too.

## 4. What to look for

Go through your own recording with this list:

- **Customer data in retrieved text.** Look for email addresses, phone numbers and account numbers that
  the user did not type.
- **Keys in pasted configuration.** Search for `KEY`, `TOKEN`, `PASSWORD` and `://`.
- **Whole files.** A coding tool may send a complete file when the question is about one function.
- **Earlier turns.** Count the messages in a late request. Check whether old documents are still there.
- **Whole records.** Code that puts a database row into a prompt often sends every column.
- **Names of internal systems.** They hide in tool descriptions and system prompts, like
  `orders-db.internal` above.
- **Calls you did not expect.** One click can cause several requests, for example one that writes a title
  for the conversation.

The file holds everything your application sent. Keep it out of version control, and delete it when you
are done.

## 5. Decide what to do about it

You have three options, and you can combine them.

**Stop sending it.** This is the best one where it works. Select the columns you need, cut old turns, and
send the relevant part of a document.

**Redact it in your own code.** This fits when the data has a few known shapes and passes through one
function. A regular expression finds email addresses well. For names you need a detection library.

**Put a redacting proxy in between.** This fits when many code paths or a framework build the requests.
LLM-Shield-Proxy is the open-source project behind this site. To try it, leave the recorder running and
start the proxy in a third terminal:

```bash
pip install "llm-shield-proxy==1.15.0"
export VALID_VIRTUAL_KEYS=sk-local-test
export UPSTREAM_BASE_URL=http://127.0.0.1:8130
export UPSTREAM_API_KEY=not-a-real-key
llm-shield-proxy --host 127.0.0.1 --port 8131
```

In the terminal of your application, change the address and the key:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8131/v1
export OPENAI_API_KEY=sk-local-test
```

We ran the same assistant again. This is the user message of the first request, as the recorder received
it:

```text
Context:
Ticket 5521 from ashley86@example.net: parcel lost, call 705-610-9635.
Config attached by customer: AWS_ACCESS_KEY_ID=AKIA<16 made-up characters>

Question: What happened with ticket 5521?
```

The email address, the phone number and the key are made up now. They differ on each run. When the model
repeats one of them in its reply, the proxy puts the real value back for your application. The tool
description, with `orders-db.internal` in it, went through unchanged.

To try one sentence without any server, run:

```bash
llm-shield-proxy redact "Ticket 5521 from ana.ruiz@example.com: parcel lost, call 415-555-0123."
```

`llm-shield-proxy demo` shows the whole round trip, including the reply. Both are on the
[command line page](/docs/cli).

## Limits

- **The recorder sees one address.** Tracing tools, error trackers and code that calls another provider
  do not pass through it.
- **It does not think.** Every reply is "Noted.", so an agent that would call a tool stops after the first
  request. You do not see the requests that would follow.
- **It saves bodies, not headers.** Your SDK also sends headers, which this file does not show.
- **The proxy does not find everything.** It does not replace names of people by default. It does replace
  values in a system prompt, but [does not put them back](/docs/proxy#if-your-system-prompt-holds-contact-details)
  by default. If your framework puts retrieved text there, read that section first. The full list is on the
  [limitations page](https://llmshieldproxy.com/docs/limitations).

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented data only.
