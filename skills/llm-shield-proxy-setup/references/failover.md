# When the provider is slow or down

Read this when the person wants a second provider, or asks about retries, time limits or answers that are cut off.
It covers model calls (`POST` with a JSON body) through the proxy. With the LiteLLM guardrail, LiteLLM calls the
provider, so set retries and fallbacks there.

## What happens without any setting

| What the first provider does | Calls to it | Then |
| :--- | :--- | :--- |
| Refuses or drops the connection, or answers HTTP 408 or 5xx | up to 4, with short waits, together up to about 4 seconds | the fallback provider |
| Its address does not answer at all | 4, and each waits for `HTTP_CONNECT_TIMEOUT_SECONDS`: with the defaults over 40 seconds together | the fallback provider |
| Answers HTTP 429 or 529, a rate limit | 1 | the fallback provider |
| Got the call and does not answer in time | 1. It may still be working on it, and bill for it. | the fallback provider |
| Answers HTTP 400, 401 or 403 | 1 | the client gets that error. **The fallback is not tried.** |
| Answers another HTTP 4xx, such as 404 | 1 | the fallback provider |
| Stops in the middle of a stream | 1 | the client gets the text so far, and an error event at the end |

No fallback provider is set at first. Then the client gets the provider's status and message. If no answer came at all,
it gets HTTP 503 with one of these messages: `Could not connect to the upstream provider`, or
`The upstream provider did not answer within HTTP_TIMEOUT_SECONDS`. So a provider key that was withdrawn or has
expired is not covered by a fallback: somebody has to fix it.

## A second provider

**This is the person's decision.** Tell them first:

- The second provider gets the same requests, with the same values replaced. They need an agreement with it too.
- It must know **the same model name** and speak **the same API format**. The proxy changes neither. The second
  answer can differ in style and quality. Good pairs are two regions, or two hosts of one model.
- It costs quota there, and the client waits longer.
- It does not cover every request. When the path picks the provider (no `UPSTREAM_BASE_URL`, and an Anthropic
  key, a Gemini key or `EXTRA_PROVIDERS`), only OpenAI requests use it. A request for Anthropic, Gemini or a
  named provider is retried, and then the client gets the error. For a second provider behind Claude or Gemini,
  set `UPSTREAM_BASE_URL` to the first one.

| What | Setting | Default |
| :--- | :--- | :--- |
| The second provider's address, written like [`UPSTREAM_BASE_URL`](choose-settings.md#provider) | `FALLBACK_BASE_URL` | not set |
| Its key. The person sets it. Without it the call goes out with no key: it never gets the first provider's key. | `FALLBACK_API_KEY` | not set |
| Retries for each provider. With `0` the first error goes to the fallback at once. | `MAX_RETRIES` | `3` |
| Retry a rate limit in the proxy too. Leave it off if the client retries by itself, as most SDKs do. | `RETRY_ON_RATE_LIMIT` | `false` |
| The switch for retries and fallback together | `ENABLE_RETRY_FAILOVER` | `true` |

Leave `ALLOW_CLIENT_UPSTREAM_OVERRIDE` off. With it, a caller can choose the second address in a header.

A call that changes something, or that is expensive, can run twice. If that matters, set `MAX_RETRIES` to `0`, and tell
the person that the SDK in the application may retry too.

## Time limits

| What | Setting | Default |
| :--- | :--- | :--- |
| Open a connection to the provider | `HTTP_CONNECT_TIMEOUT_SECONDS` | `10.0` |
| One whole answer. In a stream: the wait for the start, then the wait between two pieces. | `HTTP_TIMEOUT_SECONDS` | `120.0` |
| Another limit for one whole answer and for the start of a stream | `UPSTREAM_ATTEMPT_TIMEOUT_SECONDS` | not set |
| A whole stream | `STREAM_MAX_DURATION_SECONDS` | `3600.0` |
| The client sends its request | `REQUEST_BODY_TIMEOUT_SECONDS` | `120.0` |

- **Long answers or a reasoning model end with a timeout:** raise `HTTP_TIMEOUT_SECONDS`, or let the application stream.
- **The fallback should take over sooner:** lower it, but keep it above the longest normal answer. A shorter limit also
  cuts good answers off. For an address that does not answer, lower `HTTP_CONNECT_TIMEOUT_SECONDS` to 2 or 3.
- The client's own limit must be longer than all of this together: with a fallback, two times `HTTP_TIMEOUT_SECONDS` for
  a provider that hangs, plus four times `HTTP_CONNECT_TIMEOUT_SECONDS`. A client with a shorter limit gives up first and
  never sees the fallback's answer. Then lower these two, or raise the client's limit. Look also at the limit of a load
  balancer in front of the proxy.

Put the settings where the way of running has its settings. In Kubernetes they go in `extraEnv`, and the person adds
`FALLBACK_API_KEY` to the Secret with the other keys.

## Try it before it is needed

This trial has two made-up providers and calls no real one. Save it as `two_providers.py`, outside the application's
code. The first provider does what the model name says.

```python
import json, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        ask = json.loads(self.rfile.read(int(self.headers["content-length"])))
        text, name = ask["messages"][-1]["content"], self.server.server_port
        print(f"port {name} got: {text}", flush=True)
        case, status = ask["model"] if name == 9101 else "", 200
        if case.startswith("status-"):
            status = int(case[7:])
        if case == "slow":
            time.sleep(8)
        part = {"content": f"from port {name}: {text}"}
        message = {"index": 0, "delta" if ask.get("stream") else "message": part}
        data = json.dumps({"choices": [message]} if status == 200 else {"error": {"message": "made-up failure"}}).encode()
        stream = ask.get("stream") and status == 200
        self.send_response(status)
        self.send_header("content-type", "text/event-stream" if stream else "application/json")
        self.end_headers()
        self.wfile.write(b"data: " + data + b"\n\n" if stream else data)
        self.wfile.flush()
        if case == "stops":
            time.sleep(8)

for port in (9101, 9102):
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", port), Provider).serve_forever).start()
```

With Docker, use the version of the plan. The last command prints what each provider gets, so keep it open:

```bash
docker run -d --name shield-trial -p 127.0.0.1:4000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-shield-demo \
  -e UPSTREAM_BASE_URL=http://127.0.0.1:9101 -e UPSTREAM_API_KEY=unused \
  -e FALLBACK_BASE_URL=http://127.0.0.1:9102 -e FALLBACK_API_KEY=unused \
  -e HTTP_TIMEOUT_SECONDS=3 \
  ghcr.io/ninadphalak/llm-shield-proxy:vX.Y.Z

docker exec -i shield-trial python -u - < two_providers.py
```

With pip, run `python -u two_providers.py` in one terminal. In a second one start `llm-shield-proxy --host 127.0.0.1
--port 4000` with the same settings. Then, in another terminal:

```bash
curl -s http://127.0.0.1:4000/v1/chat/completions -H "Authorization: Bearer sk-shield-demo" \
  -d '{"model": "status-503", "messages": [{"role": "user", "content": "Write to sarah@example.com"}]}'
```

Do it once for each model name:

| Model name | What you should see |
| :--- | :--- |
| `status-503` | Port 9101 is called four times, then port 9102. The answer comes from port 9102, after 2 to 4 seconds. |
| `status-429` | One call each, and the answer comes from port 9102 at once. |
| `status-401` | One call to port 9101. The client gets HTTP 401. |
| `slow` | One call each. The answer comes from port 9102 after 3 seconds. |
| `stops`, with `"stream": true` added | The text from port 9101, then after 3 seconds an error with the code `upstream_timeout`. |

Both providers must show a made-up address, and the client the real one, `sarah@example.com`. Remove the trial with
`docker rm -f shield-trial`, or stop the two programs, and delete the file.

The trial does not show that the real second provider takes the key and the model name. Before you rely on it, the person
sends one request with invented text straight to that provider, with the application's model name.

## Notice it when it happens

A client does not see that the second provider answered. The proxy's log does: `UPSTREAM_RETRY_ATTEMPT` for each retry,
and `PROVIDER_FAILOVER_TRIGGERED` with the address for each change to the fallback. The person sets
an alert on that word in their logs.

More: [retries](https://llmshieldproxy.com/docs/features/advanced-threat-defense-enterprise-resilience/antifragile-exponential-retries),
[failover](https://llmshieldproxy.com/docs/features/advanced-threat-defense-enterprise-resilience/provider-failover-routing) and
[time and size limits](https://llmshieldproxy.com/docs/deployment#time-and-size-limits).
