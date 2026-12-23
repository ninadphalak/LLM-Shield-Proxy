---
slug: /guides/openrouter
title: OpenRouter through the proxy
sidebar_label: OpenRouter
description: Put LLM-Shield-Proxy between your application and OpenRouter, and what was checked for OpenRouter's own fields, headers, stream comments and errors.
---

# OpenRouter through the proxy

This was tested with a stand-in for OpenRouter, not with OpenRouter itself. Your application talks to
the Shield, and the Shield talks to OpenRouter. OpenRouter and the model provider behind it get
made-up values in place of personal data.

## Set it up

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e UPSTREAM_BASE_URL=https://openrouter.ai/api/v1 \
  -e UPSTREAM_API_KEY=your-openrouter-key \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

In the application, replace `https://openrouter.ai/api/v1` with the Shield's address:

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8000/v1", api_key="sk-my-client-key")
reply = client.chat.completions.create(
    model="anthropic/claude-sonnet-4.5",
    messages=[{"role": "user", "content": "Repeat this address: sarah@example.com"}],
    extra_body={"provider": {"data_collection": "deny"}},
)
print(reply.choices[0].message.content)
```

With a real key you should see `sarah@example.com` in the reply, and
`docker logs shield 2>&1 | grep PII_REDACTION_EVENT` should print one line for the request.

## What was checked

- **Request:** `models`, `route`, `provider`, `transforms`, `plugins`, `reasoning`, `usage` and the
  sampling fields arrive as you sent them. So do `HTTP-Referer`, `X-Title` and the `X-OpenRouter-*` headers.
- **Stream:** the `: OPENROUTER PROCESSING` lines pass through and do not disturb the values.
  Text and reasoning are restored, and the last chunk keeps its `usage` and `cost`.
- **Errors:** an error in the middle of a stream arrives after the text, with its code and type.
  An error before the reply keeps its HTTP status, code and message, but loses OpenRouter's
  `error.metadata`, so `error_type` is missing there.

Tested with the `openai` Python SDK 3.76.1 and a stand-in for OpenRouter on 2026-12-23
