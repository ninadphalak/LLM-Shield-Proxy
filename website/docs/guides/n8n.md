---
slug: /guides/n8n
title: n8n through the proxy
sidebar_label: n8n
description: Put LLM-Shield-Proxy between n8n's OpenAI nodes and the provider by setting the Base URL of the OpenAI credential, and check that it works.
---

# n8n through the proxy

n8n's OpenAI nodes talk to the Shield, and the Shield talks to the provider. The provider gets
made-up values in place of personal data. The next node of the workflow gets the real ones.

## Start both

You need Docker. This [compose file](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/examples/integrations/n8n/docker-compose.yml)
starts n8n and the Shield. If n8n already runs, start the Shield where n8n can reach it and go to
the next step.

```bash
curl -O https://raw.githubusercontent.com/ninadphalak/LLM-Shield-Proxy/main/examples/integrations/n8n/docker-compose.yml
export OPENAI_API_KEY=your-openai-key
export SHIELD_CLIENT_KEY="sk-shield-$(openssl rand -hex 24)"
docker compose pull
docker compose up -d
echo "$SHIELD_CLIENT_KEY"
```

## Set the credential

Open `http://localhost:5678`. Make a credential of type **OpenAI**, or edit the one you have:

- **API Key:** the `SHIELD_CLIENT_KEY` printed above
- **Base URL:** `http://llm-shield:8000/v1`

Every node that uses this credential now goes through the Shield. An **HTTP Request** node, or a
credential for another provider, does not, unless you give it the Shield's address too.

## Check it

Run a workflow whose prompt holds `sarah@example.com`, then:

```bash
docker compose logs llm-shield | grep PII_REDACTION_EVENT
```

A run that sent a value adds at least one line. n8n keeps its own record of each run, with the real
values in it.

Tested with n8n 3.7.5 on 2026-12-23: a Basic LLM Chain with the OpenAI Chat Model node, on Chat
Completions and on Responses
