---
slug: streamed-reply-arrives-all-at-once
title: "Why a streamed LLM reply arrives all at once after you add redaction"
description: Measure the time to the first piece and the gaps between pieces, find the part that holds the stream back, and see what a PII filter has to hold.
authors: [ninad]
tags: [streaming]
date: 2027-01-16
---

At the end of this article you have a script of 30 lines that prints when the first piece of a streamed
reply arrives and how long the gaps are. You can point it at each part of your system to find the one
that holds the reply back. You also know how much delay a filter really needs.

{/* truncate */}

The short answer: a filter must see a whole value before it can replace it, and a stream can cut a value
in two. The simplest filter waits for the whole reply. The user then sees nothing, and after that
everything. A better filter holds back only the end of the text it has so far.

The commands are for bash. They use Python and LLM-Shield-Proxy 1.15.0, the open-source project behind
this site. In Git Bash on Windows, use `venv/Scripts/` in place of `venv/bin/`.

## 1. The timing script

It sends one streamed chat request and notes the time of each piece of text:

```python title="timing.py"
import json
import os
import sys
import time
import urllib.request

request = urllib.request.Request(
    sys.argv[1] + "/chat/completions",
    data=json.dumps({
        "model": os.environ.get("MODEL", "test-model"),
        "stream": True,
        "messages": [{"role": "user", "content": "Where is my order? I am ana.ruiz@example.com"}],
    }).encode(),
    headers={
        "Authorization": "Bearer " + os.environ.get("API_KEY", "sk-local-test"),
        "Content-Type": "application/json",
    },
)
start = time.perf_counter()
arrived = []
with urllib.request.urlopen(request) as response:
    for line in response:
        if not line.startswith(b"data: {"):
            continue
        choices = json.loads(line[6:]).get("choices")
        if choices and choices[0]["delta"].get("content"):
            arrived.append(time.perf_counter() - start)
gaps = [later - earlier for earlier, later in zip(arrived, arrived[1:])]
print(f"pieces {len(arrived)}, first {arrived[0]:.2f} s, "
      f"longest gap {max(gaps, default=0):.2f} s, last {arrived[-1]:.2f} s")
```

The address has to end in `/v1`. For a real provider or your own gateway, set `API_KEY` and `MODEL` first.

## 2. A provider with a known rhythm

A real model is faster on one call and slower on the next. For a comparison, use a stand-in that sends 5
characters every 0.05 seconds. That is 100 characters per second:

```python title="provider.py"
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPLY = (
    "Thanks for the details. Your order left the warehouse this morning and "
    "should reach you on Thursday. If the box is damaged, take a photo before "
    "you open it and write to help@example.com with the order number. We "
    "answer every message within one working day, and we pay for the return."
)


class Provider(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for start in range(0, len(REPLY), 5):
            time.sleep(0.05)
            delta = {"content": REPLY[start:start + 5]}
            event = {"id": "stub", "object": "chat.completion.chunk", "created": 0,
                     "model": "test-model", "choices": [{"index": 0, "delta": delta}]}
            self.wfile.write(f"data: {json.dumps(event)}\n\n".encode())
            self.wfile.flush()
        self.wfile.write(b"data: [DONE]\n\n")


ThreadingHTTPServer(("127.0.0.1", 8170), Provider).serve_forever()
```

## 3. Two filters

Both filters below replace email addresses, and both sit between the script and the provider. `hold_all`
waits for the whole reply. `hold_tail` sends everything up to the last character that cannot be in an
email address, such as a space, and keeps the rest until more text arrives.

```python title="filter.py"
import json
import re
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# Everything up to the last character that no address can contain.
SAFE = re.compile(r".*[^\w.+@-]", re.DOTALL)


def hold_all(pieces):
    yield EMAIL.sub("[EMAIL]", "".join(pieces))


def hold_tail(pieces):
    tail = ""
    for piece in pieces:
        tail += piece
        safe = SAFE.match(tail)
        if safe:
            yield EMAIL.sub("[EMAIL]", safe.group())
            tail = tail[safe.end():]
    yield EMAIL.sub("[EMAIL]", tail)


def text_pieces(response):
    for line in response:
        if line.startswith(b"data: {"):
            yield json.loads(line[6:])["choices"][0]["delta"].get("content", "")


class Filter(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        with urllib.request.urlopen("http://127.0.0.1:8170" + self.path, body) as response:
            for text in clean(text_pieces(response)):
                event = {"choices": [{"index": 0, "delta": {"content": text}}]}
                self.wfile.write(f"data: {json.dumps(event)}\n\n".encode())
                self.wfile.flush()
        self.wfile.write(b"data: [DONE]\n\n")


clean = {"all": hold_all, "tail": hold_tail}[sys.argv[1]]
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Filter).serve_forever()
```

This is a small example for the measurement. It has no error handling, so do not put it in production.

## 4. Measure

In the first terminal, in the folder with the three files, start everything:

```bash
python -m venv venv
source venv/bin/activate
pip install "llm-shield-proxy==1.15.0"

export VALID_VIRTUAL_KEYS=sk-local-test
export UPSTREAM_BASE_URL=http://127.0.0.1:8170
export UPSTREAM_API_KEY=not-a-real-key

python provider.py 2> provider.log &
python filter.py all 8171 2> all.log &
python filter.py tail 8172 2> tail.log &
llm-shield-proxy --host 127.0.0.1 --port 8173 > default.log 2>&1 &
ENABLE_RESPONSE_PII_REDACTION=true \
  llm-shield-proxy --host 127.0.0.1 --port 8174 > scan.log 2>&1 &
```

Wait until `default.log` and `scan.log` both contain `Uvicorn running`. In a second terminal, in the same
folder, run the script against each address. The first round is a warm-up, because the first request to a
new process is slower:

```bash
for round in warm-up measured; do
  echo "$round"
  for port in 8170 8171 8172 8173 8174; do
    echo "$port: $(python timing.py http://127.0.0.1:$port/v1)"
  done
done
```

The measured round printed:

```text
8170: pieces 57, first 0.08 s, longest gap 0.05 s, last 2.91 s
8171: pieces 1, first 2.91 s, longest gap 0.00 s, last 2.91 s
8172: pieces 44, first 0.14 s, longest gap 0.20 s, last 2.92 s
8173: pieces 57, first 0.10 s, longest gap 0.05 s, last 2.92 s
8174: pieces 12, first 0.85 s, longest gap 0.20 s, last 2.92 s
```

These are the same lines with names:

| Path | Pieces | First piece | Longest gap |
| --- | --- | --- | --- |
| Direct | 57 | 0.08 s | 0.05 s |
| Filter that holds all | 1 | 2.91 s | none |
| Filter that holds the tail | 44 | 0.14 s | 0.20 s |
| Proxy, defaults | 57 | 0.10 s | 0.05 s |
| Proxy, reply scanning on | 12 | 0.85 s | 0.20 s |

This is one laptop, one measured run for each path, and a local stand-in. The numbers show the shape of
the delay. They are not a benchmark. Your times depend on your model and network.

When you are done, type `kill $(jobs -p)` in the first terminal.

## 5. Read the result

Look at the `last` time in the output first. Every path finished at about the same time. The filters did
not make the reply slower. They changed when the user could start to read.

- **Hold all.** One piece, at the end. The application still uses streaming, and the user gains nothing
  from it.
- **Hold the tail.** The first word arrives as soon as the space after it does. The longest gap comes from
  the longest run of text without a space, which here is the email address.
- **The proxy with its defaults.** It replaced the email address in the request. In the reply it only
  puts replaced values back, so it holds text only while that text could be the start of a stand-in. This
  reply contained none, and the rhythm is the provider's.
- **The proxy with reply scanning.** It also looks for personal data that the model wrote itself, and it
  replaced `help@example.com`. For that it holds back the last 64 characters.

You can estimate the delay of such a filter before you build it. Divide the characters it holds by the
characters per second of your model. Here, 64 characters at 100 per second are 0.64 seconds. The measured
time is a little longer, because the proxy also sent the text in larger pieces.

## 6. What you can do

1. **Find the part that waits.** Run the script against the provider, then against each layer in front of
   it. The layer where the count of pieces falls to one or a few is the one that holds the text.
2. **Check the web server too.** It may not be the filter. nginx, for example, buffers responses by
   default. Its [documentation](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_buffering)
   describes `proxy_buffering off` and the `X-Accel-Buffering: no` response header.
3. **Ask what the filter needs to hold.** A pattern for email addresses can let go at a space. Phone
   numbers, card numbers and street addresses contain spaces, so they need a longer tail. A model that
   reads whole sentences to find names may need a sentence.
4. **Do not shorten the tail to zero.** A filter that looks at each piece alone is fast and misses a value
   that is cut in two. After any change, run a
   [test that cuts the text at every position](/articles/streamed-reply-filter-test).
5. **Filter the reply only if you need to.** If your concern is what the provider receives, filter the
   request. That happens before the stream starts, so no part of the reply waits for it.
6. **If you must hold everything, show it.** A progress message is better than an empty screen.

In the proxy, reply scanning is off by default. `ENABLE_RESPONSE_PII_REDACTION` turns it on. `RESPONSE_PII_SCAN_WINDOW` sets the number of characters
it holds, from 16 to 4096. The [settings page](/docs/deployment) describes both settings.

## Limits

- **The script measures delay only.** It does not say whether the filter found every value.
- **It reads the OpenAI chat format.** For another API, change the line that takes out the text.
- **It does not see the browser.** Your own server or page can still collect the pieces before it shows
  them.
- **A fixed rhythm is kind.** A real model pauses and then sends several pieces together, so repeat the
  run a few times against it.
- **Detection has limits of its own.** The proxy does not replace names of people by default. The
  [limitations page](https://llmshieldproxy.com/docs/limitations) has the full list.

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented values only.
