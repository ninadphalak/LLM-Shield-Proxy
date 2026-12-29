# Run it with Docker Compose

Add the proxy as a service to the project's own Compose file. Show the whole change first.

## The service

Replace `X.Y.Z` with a version from the
[releases page](https://github.com/ninadphalak/LLM-Shield-Proxy/releases).

```yaml
services:
  llm-shield:
    image: ghcr.io/ninadphalak/llm-shield-proxy:vX.Y.Z
    environment:
      # The provider key stays here. The application never gets it.
      OPENAI_API_KEY: ${OPENAI_API_KEY:?Set OPENAI_API_KEY}
      # The key the application sends to the proxy.
      VALID_VIRTUAL_KEYS: ${SHIELD_CLIENT_KEY:?Set SHIELD_CLIENT_KEY}
    restart: unless-stopped
```

- For Anthropic or Gemini, use `ANTHROPIC_API_KEY` or `GEMINI_API_KEY`, also next to the OpenAI key, and set no
  address (1.16.0 or later). For another provider see
  [choose-settings.md](choose-settings.md#provider).
- Add one line under `environment` for each other setting of the plan.
- There is no `ports` entry. The other services reach the proxy by its service name, and nothing
  outside the Compose network can. If a program on the host must reach it, add
  `"127.0.0.1:8000:8000"` under `ports`.
- The image has a health check.

## LiteLLM

If LiteLLM calls the model, its service keeps its provider keys. Do not make the changes of the next
section to it. Instead:

1. Leave `OPENAI_API_KEY` out of the `llm-shield` service above.
2. Add `LLM_SHIELD_PROXY_API_KEY: ${SHIELD_CLIENT_KEY:?Set SHIELD_CLIENT_KEY}` and the `depends_on`
   block below to LiteLLM's service.
3. Add the guardrail from [wire-clients.md](wire-clients.md#litellm), with
   `api_base: http://llm-shield:8000`.

## An application that calls the provider itself

In the application's service, change three things:

```yaml
    environment:
      OPENAI_API_KEY: ${SHIELD_CLIENT_KEY:?Set SHIELD_CLIENT_KEY}
    depends_on:
      llm-shield:
        condition: service_healthy
```

1. It gets the client key in place of the provider key. Look for the provider key in `env_file` too,
   and tell the person if the application still gets it that way.
2. It waits until the proxy is healthy.
3. Its base URL becomes `http://llm-shield:8000/v1`, or `http://llm-shield:8000` for the Anthropic
   SDK. See [wire-clients.md](wire-clients.md). Do not use `localhost`: in a container that is the
   container itself.

## The client key

The person makes the client key and stores it where Compose reads the provider key. If that is a
`.env` file, check first that git ignores it (`git check-ignore .env`). Then the person runs:

```bash
echo "SHIELD_CLIENT_KEY=sk-shield-$(openssl rand -hex 24)" >> .env
```

The command does not show the key.

## Redis

Needed only if conversations must survive a restart or more than one copy runs. If the project has a
Redis service, add this to the `llm-shield` service, with the name of that service:

```yaml
      REDIS_URL: redis://redis:6379/0
```

If the Redis has a password, take the whole URL from a variable, as with the keys. If the project has
no Redis, ask the person before you add one.

With `REDIS_URL` set, the proxy answers HTTP 503 while Redis cannot be reached. It does not send the
request unmasked.

## Start it

After the yes, start the proxy alone:

```bash
docker compose config --quiet
docker compose up -d llm-shield
docker compose logs llm-shield
```

The first command checks the file. Do not run it without `--quiet`: it would print the keys.

Read the start-up summary in the log as described at the end of [run-local.md](run-local.md#after-the-start).

When parts 1 to 3 of [check-it-works.md](check-it-works.md) pass, `docker compose up -d` starts the application
with its new address.

To upgrade, change the tag, then run `docker compose pull llm-shield` and `docker compose up -d`.

## Open WebUI and n8n

For a new install of either one, the project has a Compose file with both services in it:
[Open WebUI](https://llmshieldproxy.com/docs/guides/open-webui) and
[n8n](https://llmshieldproxy.com/docs/guides/n8n). Use it as the page says.
