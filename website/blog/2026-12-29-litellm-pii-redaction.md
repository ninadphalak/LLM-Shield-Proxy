---
slug: litellm-pii-redaction
title: "How to keep personal data out of the requests your LiteLLM proxy sends"
description: Add a PII redaction guardrail to LiteLLM's config.yaml, see what the provider receives with a stand-in server, and keep a check that fails when the guardrail is off.
authors: [ninad]
tags: [litellm]
date: 2026-12-29
---

At the end of this article, your LiteLLM proxy replaces the email addresses, card numbers and other values
that it recognises before a request leaves, and puts them back in the reply. You also have a script that
fails when this stops working.

{/* truncate */}

You need the script because a reply looks the same with the guardrail on or off. Only the provider's side
shows the difference, so the script looks there. It works for any other redaction guardrail that restores
the reply, too.

We ran everything below with LiteLLM 1.115.1 and LLM-Shield-Proxy 1.15.0, the open-source project behind
this site. We call it the Shield here, because LiteLLM is a proxy too. The commands are for bash. In Git Bash
on Windows, write `shield-venv/Scripts/` where step 2 says `shield-venv/bin/`.

## 1. Check your LiteLLM version

```bash
litellm --version
```

The guardrail ships in LiteLLM 1.106.0 and later. An older LiteLLM starts with the same configuration, logs
`Skipping guardrail`, and sends every request unredacted. For those versions, see
[older LiteLLM versions](/docs/features/litellm-integration#older-litellm-versions).

## 2. Start the Shield

Install it in its own virtual environment, so that its packages and LiteLLM's do not mix:

```bash
python -m venv shield-venv
shield-venv/bin/pip install "llm-shield-proxy>=1.15.0"
VALID_VIRTUAL_KEYS=sk-shield-demo shield-venv/bin/llm-shield-proxy --host 127.0.0.1 --port 8110
```

`sk-shield-demo` is the key that LiteLLM will send to the Shield. It is made up. Use a random one before
anything outside your machine can reach the port.

The Shield gets no provider key. LiteLLM still calls the model and keeps its provider keys. The start-up
text says `Provider key set: no`, and that is right here.

## 3. Add the guardrail and a stand-in model

Keep your own models in `config.yaml`. Add the `stand-in` model and the guardrail:

```yaml title="config.yaml"
model_list:
  - model_name: my-model
    litellm_params:
      model: openai/gpt-4o-mini
      api_key: os.environ/OPENAI_API_KEY
  - model_name: stand-in
    litellm_params:
      model: openai/stand-in
      api_base: http://127.0.0.1:8111/v1
      api_key: not-a-real-key

guardrails:
  - guardrail_name: llm-shield
    litellm_params:
      guardrail: llm_shield_proxy
      mode: [pre_call, post_call]
      default_on: true
      api_base: http://127.0.0.1:8110
      api_key: os.environ/LLM_SHIELD_PROXY_API_KEY
```

Three settings matter most:

- `mode` needs both parts. `pre_call` replaces values in the request, and `post_call` restores the reply.
- `default_on: true` runs the guardrail on every request. Without it, only requests that name the guardrail
  use it.
- `api_base` is the Shield's address as LiteLLM sees it, without `/v1`. In a container, `127.0.0.1` is the
  container itself.

The `stand-in` model points at a small server on your machine. It takes the provider's place, saves the
text it receives and repeats it in the reply:

```python title="provider.py"
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Provider(BaseHTTPRequestHandler):
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        text = request["messages"][-1]["content"]
        with open("received.txt", "a", encoding="utf-8") as file:
            file.write(text + "\n")
        message = {"role": "assistant", "content": "You wrote: " + text}
        choice = {"index": 0, "message": message, "finish_reason": "stop"}
        reply = {"id": "test", "object": "chat.completion", "created": 0, "model": "test", "choices": [choice]}
        body = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


HTTPServer(("127.0.0.1", 8111), Provider).serve_forever()
```

Start it in a second terminal with `python provider.py`. Start LiteLLM in a third:

```bash
export OPENAI_API_KEY=your-provider-key
export LLM_SHIELD_PROXY_API_KEY=sk-shield-demo
export LITELLM_MASTER_KEY="sk-$(openssl rand -hex 32)"
echo "$LITELLM_MASTER_KEY"
litellm --config config.yaml --host 127.0.0.1 --port 8112
```

The `echo` line prints the random key that clients send to LiteLLM. Copy it, because step 4 needs it.

## 4. Prove what the provider received

This script sends two invented values through LiteLLM and compares both ends:

```python title="check_redaction.py"
import os
import pathlib
import sys

import httpx

SECRETS = ["sarah@example.com", "4111 1111 1111 1111"]
TEXT = "Refund order 77 for " + ", card ".join(SECRETS)
log = pathlib.Path("received.txt")
log.write_text("")
reply = httpx.post(
    "http://127.0.0.1:8112/v1/chat/completions",
    headers={"Authorization": "Bearer " + os.environ["LITELLM_MASTER_KEY"]},
    json={"model": "stand-in", "messages": [{"role": "user", "content": TEXT}]},
    timeout=30,
)
received = log.read_text()
print("Provider received:", received.strip() or "nothing")
print("Client got:", reply.text if reply.is_error else reply.json()["choices"][0]["message"]["content"])
if "Refund order 77" not in received:
    sys.exit("FAIL: the stand-in provider did not get the request")
if any(secret in received for secret in SECRETS):
    sys.exit("FAIL: a planted value reached the provider")
if not all(secret in reply.text for secret in SECRETS):
    sys.exit("FAIL: the reply was not restored")
print("PASS")
```

Open a fourth terminal in the folder of `provider.py`. Set `LITELLM_MASTER_KEY` there to the key that you
copied, and run `python check_redaction.py`. The script needs `httpx`, so use the Python environment of
LiteLLM, which already has it.

```text
Provider received: Refund order 77 for lindsay29@example.org, card 180044503841561
Client got: You wrote: Refund order 77 for sarah@example.com, card 4111 1111 1111 1111
PASS
```

The first line is what a real provider would have seen. The made-up values differ on each run.

## 5. See what a failure looks like

A check that you have never seen fail proves little. Change `default_on` to `false`, restart LiteLLM and run
the script again:

```text
Provider received: Refund order 77 for sarah@example.com, card 4111 1111 1111 1111
Client got: You wrote: Refund order 77 for sarah@example.com, card 4111 1111 1111 1111
FAIL: a planted value reached the provider
```

The client got the same reply as before. LiteLLM reported no error.

Change it back and restart LiteLLM. Then stop the Shield and run the script once more. LiteLLM blocks the request:

```text
Provider received: nothing
Client got: {"error":{"message":"Guardrail raised an exception, Guardrail: llm-shield, Message: LLM Shield Proxy is unreachable; blocking the request.", ...
FAIL: the stand-in provider did not get the request
```

So an outage of the Shield stops your requests. Watch it as you watch LiteLLM.

## 6. Check it in production

For real traffic, look at the Shield's log. Each request that is not streamed leaves these two lines:

```text
"POST /v1/guard/redact HTTP/1.1" 200 OK
"POST /v1/guard/rehydrate HTTP/1.1" 200 OK
```

No `guard/` lines while requests succeed means that LiteLLM did not call the Shield. The
[table of symptoms](/docs/features/litellm-integration#step-4-is-it-on) covers the other cases.

Run `check_redaction.py` in CI with a copy of your real `config.yaml`, and again after each LiteLLM
upgrade. Put in one planted value for each kind of data that your users send.

## Limits

- **Names of people are sent as written** with the default settings. You can add a
  [name model](/docs/features/data-protection-pii-redaction/bring-your-own-name-model). LiteLLM also has a
  [Presidio guardrail](https://docs.litellm.ai/docs/proxy/guardrails/pii_masking_v2). Its page lists a
  `PERSON` type and an `output_parse_pii` setting that restores values. It needs two Presidio containers. We
  did not test it for this article.
- **Not every route is covered.** The guardrail covers chat completions, completions, responses and
  messages. Compare the routes your clients call with
  [the list](/docs/features/litellm-integration#turn-it-on).
- **Two LiteLLM options do not go with it.** Do not set `scan_raw_request` or `run_in_parallel` on this
  guardrail. The [known limits](/docs/features/litellm-integration#known-limits) say why.
- **More than one Shield process needs Redis.** Without `REDIS_URL`, a reply can keep the made-up values.
- **The check covers only what you plant.** Detection is not complete. Read the
  [limitations page](/docs/limitations) before you rely on it.

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented values only.
