---
slug: /guides/vercel-ai-sdk
title: Vercel AI SDK through the proxy
sidebar_label: Vercel AI SDK
description: Point the Vercel AI SDK's OpenAI, Anthropic or OpenRouter provider at LLM-Shield-Proxy with baseURL. Works with generateText, streamText and tools.
---

# Vercel AI SDK through the proxy

Start the proxy as in the [quick start](../proxy.md). Then make the provider with the proxy's address
and one of its client keys. Everything after that stays as it is.

```bash
npm install ai @ai-sdk/openai @ai-sdk/anthropic
```

```js
import { createOpenAI } from '@ai-sdk/openai';
import { streamText } from 'ai';

const openai = createOpenAI({ baseURL: 'http://127.0.0.1:8000/v1', apiKey: 'sk-my-client-key' });

const result = streamText({
  model: openai('gpt-4o-mini'),
  prompt: 'Repeat this address: sarah@example.com',
});
for await (const text of result.textStream) process.stdout.write(text);
```

For Anthropic, use `createAnthropic` from `@ai-sdk/anthropic` with the same two settings and a proxy
that has `UPSTREAM_BASE_URL=https://api.anthropic.com`. Here the address ends in `/v1`, unlike in
Anthropic's own SDK. For OpenRouter, use `createOpenRouter` from `@openrouter/ai-sdk-provider` and
the proxy of the [OpenRouter page](openrouter.md).

`openai('...')` calls the Responses API and `openai.chat('...')` calls Chat Completions. The proxy
handles both. A model name without a provider, such as `model: 'openai/gpt-4o'`, goes to Vercel's
own gateway and past the proxy.

Your tools get the real values in their arguments. What they return is masked before the provider
sees it. This was run with `generateText` and `streamText` over two tool calls and an answer, with
OpenAI (both APIs), Anthropic and OpenRouter.

Tested with `ai` 7.1.18, `@ai-sdk/openai` 4.0.143, `@ai-sdk/anthropic` 4.0.127 and
`@openrouter/ai-sdk-provider` 3.1.0 on 2026-12-23
