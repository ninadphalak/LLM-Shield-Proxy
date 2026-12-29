---
slug: /guides/openrouter
title: OpenRouter through the proxy
sidebar_label: OpenRouter
description: Put LLM-Shield-Proxy between your application and OpenRouter, and what was checked for OpenRouter's own fields, headers, stream comments and errors.
---

# OpenRouter through the proxy

The checks listed on this page were made with a stand-in in OpenRouter's dialect. On 2026-12-29,
release 1.16.0 was also run against OpenRouter itself with a free model, streamed and not streamed, and
the values came back. Your application talks to the Shield, and the Shield talks to OpenRouter. OpenRouter and the model provider behind it get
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
  Since 1.13.0 an error before the reply keeps its HTTP status, code, message and OpenRouter's
  `error.metadata`, `error_type` and the `X-RateLimit-*` values included. 1.12.0 drops the metadata.

What comes back in such an early error is always scanned for personal data. An id that looks like a
key or a phone number is redacted: a long `user_id` usually comes back as `[SECRET_KEY_REDACTED]`. If the error
quotes your request, as `flagged_input` does, you do not get your own values back there: an e-mail
address reads `[EMAIL_REDACTED]`.

The checks above were made with the `openai` Python SDK 3.76.1 and a stand-in in OpenRouter's dialect on
2026-12-23. On 2026-12-29, release 1.16.0 was also run against OpenRouter itself with a free model,
streamed and not streamed, and the values came back.
