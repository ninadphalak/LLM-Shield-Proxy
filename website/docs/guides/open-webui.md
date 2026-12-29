---
slug: /guides/open-webui
title: Open WebUI through the proxy
sidebar_label: Open WebUI
description: Put LLM-Shield-Proxy between Open WebUI and an OpenAI-compatible provider with one compose file, and check that it works.
---

# Open WebUI through the proxy

Open WebUI talks to the Shield, and the Shield talks to the provider. The provider gets made-up
values in place of personal data. The chat shows the real ones.

## New install

You need Docker. Download [this compose file](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/examples/integrations/openwebui/docker-compose.yml) and start it:

```bash
curl -O https://raw.githubusercontent.com/ninadphalak/LLM-Shield-Proxy/main/examples/integrations/openwebui/docker-compose.yml
export OPENAI_API_KEY=your-openai-key
export SHIELD_CLIENT_KEY="sk-shield-$(openssl rand -hex 24)"
docker compose pull
docker compose up -d
```

Open `http://localhost:3000` after a minute or two, make the first account, pick a model and send
`Repeat this address: sarah@example.com`. For a provider other than OpenAI, also set
`UPSTREAM_BASE_URL` to its OpenAI-compatible address.

## Open WebUI is already running

Start the Shield where Open WebUI can reach it, then sign in as an administrator and open
**Settings**, **Connections**. Edit the OpenAI connection: set the URL to the Shield's address
with `/v1`, such as `http://llm-shield:8000/v1`, and the key to one of the Shield's
`VALID_VIRTUAL_KEYS`. In a container, `localhost` is the container itself. Turn off or edit every
other connection: a connection that names a provider directly goes past the Shield.

## Check it

```bash
docker compose logs llm-shield | grep PII_REDACTION_EVENT
```

A message that held a value adds at least one line. If it adds none, Open WebUI is not going through
the Shield.

What does not go through the Shield: web search, speech and image tools, and embeddings, when they
have an address of their own in Open WebUI's settings.

Tested with Open WebUI 0.14.3 on 2026-12-23

## A filter function, if you must keep your connections

Use the filter only if you cannot make the Shield your OpenAI connection. The connection set-up above
stays the complete one, because titles, tags, follow-up questions and memories go through the proxy
there.

The filter runs on Open WebUI's chat route. It does not cover programs that call Open WebUI's `/openai/chat/completions`
or `/api/v1/messages`. With the proxy set as the connection's URL, those calls are covered.

The source is in
[`examples/integrations/openwebui/filter/`](https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/examples/integrations/openwebui/filter).
It was run on Open WebUI 0.14.3 with proxy 1.16.0 and a stand-in provider. Its
[README](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/examples/integrations/openwebui/filter/README.md)
has the set-up steps and the limits. You can add the filter from its page in
[Open WebUI's community catalogue](https://openwebui.com/posts/c04f987a-d0d7-4a84-a678-b175f4306962) with **Get function**, or paste the file.
