---
slug: /guides/dify
title: Dify through the proxy
sidebar_label: Dify
description: Put LLM-Shield-Proxy between Dify and the model provider, with Dify's OpenAI-compatible model entry or with the LLM-Shield-Proxy model plug-in.
---

# Dify through the proxy

Dify talks to the Shield, and the Shield talks to the provider. The provider gets stand-ins in
place of the personal data that the proxy detects. The reply that Dify shows has the real values.

First [start the proxy](../proxy.md) where Dify can reach it, with your provider key and a client
key in `VALID_VIRTUAL_KEYS`. When Dify runs in Docker, `localhost` is the container itself. With
Docker Desktop, use `http://host.docker.internal:8000`.

## Without a plug-in

This is the general base URL route. It is **not run with Dify**. In Dify's
**OpenAI-API-compatible** model provider, add a model:

- **API endpoint URL:** the proxy's address with `/v1`
- **API Key:** a key from `VALID_VIRTUAL_KEYS`, not the provider's key

## With the LLM-Shield-Proxy plug-in

The plug-in is a model provider for chat models. On top of the entry above:

- When you save a model, it refuses an address that is not the proxy, such as the provider's own.
- It has a field for a provider that you named in
  [`EXTRA_PROVIDERS`](../deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones).
- It lets you choose the stand-in style for each model.

Until it is on the Dify Marketplace, you install it as a local package built from its
[source folder](https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/examples/integrations/dify).

1. Get the source and build the package with Dify's
   [plug-in command line tool](https://github.com/langgenius/dify-plugin-daemon/releases)
   (0.6.20 was used). The download is named for your system, such as `dify-plugin-linux-amd64`. Make it executable
   (`chmod +x`) and use its name in place of `dify` below:

   ```bash
   git clone https://github.com/ninadphalak/LLM-Shield-Proxy.git
   dify plugin package ./LLM-Shield-Proxy/examples/integrations/dify
   ```

   This writes `dify.difypkg`.

2. The package is not signed. Add the line `FORCE_VERIFYING_SIGNATURE=false` to Dify's `docker/.env`,
   which does not have it yet, and restart Dify. This lets Dify install any unsigned plug-in.
3. In Dify, install `dify.difypkg` as a local package file on the **Plugins** page.
4. Open **Settings**, **Model Provider**, **LLM-Shield-Proxy** and add a model: the model's name,
   the proxy's address without `/v1`, and a key from `VALID_VIRTUAL_KEYS`. The other fields are
   described in the plug-in's
   [README](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/examples/integrations/dify/README.md).

Dify downloads the plug-in's Python packages while it installs, and gives up after 120 seconds. On
a slow network, raise `PLUGIN_PYTHON_ENV_INIT_TIMEOUT` in the same file.

## Check it

Send `Repeat this address: sarah@example.com` in an app that uses the model, then look for a
`PII_REDACTION_EVENT` line in the proxy's log. If there is none, the app is not going through the
Shield.

## Limits

- The plug-in serves chat models only, over Chat Completions.
- Embeddings of a knowledge base do not go through it. Neither do reranking, speech, tools and HTTP
  nodes, or models of other providers in Dify.
- A Dify Cloud workspace needs a proxy that it can reach over the internet, with HTTPS and a long
  random client key.
- Dify gives a model plug-in no conversation id, so the plug-in sends no `X-Session-ID`.
- Dify keeps the real values in its own database and logs.

What the proxy finds and misses is on [Limitations](../limitations.md).

The plug-in was run with Dify Community 1.21.1, proxy 1.16.0 and a stand-in provider on
2026-12-29: a chatbot (streamed and not, two turns), an agent with a tool, and a chatflow (two
turns). The install and the set-up went through Dify's console API.
