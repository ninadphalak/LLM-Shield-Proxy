# LLM-Shield-Proxy

**Author:** [ninadphalak](https://github.com/ninadphalak)
**Type:** Model provider
**Source:** https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/examples/integrations/dify

Use chat models in Dify through your own [LLM-Shield-Proxy](https://llmshieldproxy.com). The proxy replaces the emails,
phone numbers, card numbers, API keys and other values it detects with stand-ins before the prompt goes to the model
provider. It puts the real values back in the reply, also while the reply is streamed.

```text
The Dify user writes:     Write to sarah@example.com
The provider receives:    Write to lindsay29@example.org
The Dify user reads:      I will contact sarah@example.com today.
```

## What you need

- An LLM-Shield-Proxy, version 1.16.0 or later, that Dify can reach. It is free, open source (Apache 2.0) and runs on
  your side.
- A key of your model provider. You give it to the proxy, not to Dify.

**Dify Cloud:** the plugin calls the proxy from Dify's servers. So a Cloud workspace needs a proxy with an address that
is open to the internet, with HTTPS and a long random proxy key. A proxy on your laptop or in a private network works
only with a self-hosted Dify.

## Setup

1. Start the proxy. This example is for OpenAI:

   ```bash
   docker run -d --name shield -p 8000:8000 \
     -e VALID_VIRTUAL_KEYS=<a long random key> \
     -e OPENAI_API_KEY \
     ghcr.io/ninadphalak/llm-shield-proxy:latest
   ```

   This opens port 8000 to your network. The random key is what keeps others out.
2. In Dify, open **Settings**, **Model Provider**, **LLM-Shield-Proxy** and add a model.
3. Fill in the form:

   | Field | What to enter |
   | --- | --- |
   | Model Name | The provider's name for the model, such as `gpt-4o-mini` |
   | Proxy URL | The proxy's address, such as `http://<proxy-host>:8000`. In Docker, `localhost` is the container itself. With Docker Desktop, use `http://host.docker.internal:8000` |
   | Proxy Key | The key from `VALID_VIRTUAL_KEYS`. Not the provider's key |
   | Provider Name on the Proxy | Empty for OpenAI. For another provider, see below |
   | Stand-in Style | Made-up values, tags such as `[EMAIL_1]`, or `[REDACTED]` without restoring |

When you save, the plugin asks the address if it is an LLM-Shield-Proxy. If you enter the address of a model provider by
mistake, the model is not saved. Then it sends the message `ping` to the model.

## Usage

Pick the model in a Chatbot, Agent, Chatflow or Workflow app, as you would pick any other chat model.

**Another provider.** Name it in `EXTRA_PROVIDERS` on the proxy, and enter that name in the form:

```bash
EXTRA_PROVIDERS="ollama=http://host.docker.internal:11434,openrouter=https://openrouter.ai/api/v1 OPENROUTER_API_KEY"
```

[How to add a provider to the proxy](https://llmshieldproxy.com/docs/deployment#a-local-model-or-another-provider-next-to-the-cloud-ones)

## Limits

- **Detection is not complete.** Names of people are sent as written, unless you set up a
  [name model](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/bring-your-own-name-model).
- **Only this model is covered.** Embeddings of a knowledge base, reranking, speech, tools, HTTP nodes and models of other
  providers do not go through the proxy.
- **Dify still stores the real values** in its own database and logs.
- **Text inside images is not read.** An image goes to the provider as it is.
- **Values in your system prompt** come back as stand-ins, not as the real ones. If the model has to tell the user your
  own address, list it in `REDACTION_ALLOW_VALUES` on the proxy.
- Chat models only. No text completion mode and no Responses API.
- The plug-in cannot be used with DeepInfra, or with Cloudflare AI Gateway at its `/compat` address. It always adds `/v1`
  to the proxy's address, and these two addresses need a path without it.

## Support

[Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues). Leave out keys and personal data.
