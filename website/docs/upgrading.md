---
slug: /upgrading
title: Upgrading
sidebar_label: Upgrading
description: What to read and do when you move LLM-Shield-Proxy from an older version to the newest, one short list per release from 1.8.0.
---

# Upgrading

Read every section below between your version and the newest. Each one points to the full release page.

If you use Redis (`REDIS_URL`), upgrade all replicas together.

With pip:

```bash
pip install -U llm-shield-proxy
```

With Docker, pull the new image first. `docker run` does not update an image that is already on the machine, even for `latest`. Then start the container again with the same `docker run` command you used before:

```bash
docker pull ghcr.io/ninadphalak/llm-shield-proxy:latest
```

An upgrade is a restart. Without `REDIS_URL`, the values stored for a session live in the process, and a session started before the restart loses them.

## 1.8.0

- If you copied `.env.example` and kept its `SHIELD_ENCRYPTION_KEY` (64 zeros), generate a new key and set it on every replica at once. 1.8.0 does not start with the old key.
- If you use Redis, upgrade all replicas together. With the agent loop breaker, the records 1.7.3 wrote hold request text and stay in Redis for up to 10 minutes after the last 1.7.3 replica stops. The release page has the command that removes them now.
- If your clients put personal data in request headers, or you run with `ENABLE_DEEP_PAYLOAD_REDACTION=false`, upgrade. Each fix has a workaround if you cannot upgrade yet.

Full notes: [1.8.0, who must act](releases/1.8.0.md#who-must-act).

## 1.9.0

- Start-up is stricter. The removed `ALLOW_INSECURE_SHIELD_ENCRYPTION_KEY` setting, a weak or published `SHIELD_ENCRYPTION_KEY`, a `config.yaml`, `.env` or `CUSTOM_REGEX_PATH` file with a problem, and a `UPSTREAM_BASE_URL`, `FALLBACK_BASE_URL` or `REDIS_URL` without a scheme or host now stop the proxy with exit status 2. The release page names the setting that starts the proxy as before.
- Behaviour changed in these places: native `/v1/messages` requests with an OpenAI-format body are not converted, a session id that is an email, a formatted phone number or an SSN is written as `sid-` and 16 hex characters in audit records (`AUDIT_SESSION_ID=raw` restores the old output), a long non-streamed call, or a Gemini or Bedrock stream, that takes more than 120 seconds fails with HTTP 503 (`UPSTREAM_ATTEMPT_TIMEOUT_SECONDS=0` removes the limit), personal data in a URL path or query is replaced (`REQUEST_PATH_PII_POLICY=pass` restores 1.8.0), and a provider 429 or 529 goes back to the client (`RETRY_ON_RATE_LIMIT=true` retries in the proxy).
- Also check: set `ENABLE_EXT_PROC=true` if you use the Envoy listener, run `pip install opentelemetry-exporter-otlp-proto-grpc` if you use the gRPC exporter under `opentelemetry-instrument`, set `OPENAI_API_KEY` for `docker compose up` from the repository, and read the notes on MCP tool names, log lines and `/v1/guard/redact`.

Full notes: [1.9.0, who must act](releases/1.9.0.md#who-must-act).

## 1.9.1

- This release fixes a gap in detection: a value right after a JSON escape such as `\n` reached the provider. Every install on 1.9.0 or earlier should upgrade. There are no new settings.

Full notes: [1.9.1](releases/1.9.1.md#upgrade).

## 1.10.0

- Upgrade if you run LiteLLM with `azure/*` models (or the openai SDK's `AzureOpenAI` client) pointed at the proxy: 1.9.x answered `401` to the key in the `api-key` header.
- Upgrade if you use the LiteLLM guardrail with tool calls, or if your prompts carry IPv6 addresses.
- From 1.9.x nothing else is needed. Each behaviour change on the release page says how to keep the old behaviour.

Full notes: [1.10.0, who should upgrade and upgrade](releases/1.10.0.md#upgrade).

## 1.11.0

- Upgrade if you stream chat completions with a loop that reads `chunk.choices[0]` on every chunk, if you use openai-python's `chat.completions.stream()` helper, or if you run the LiteLLM guardrail with a Shield that has no Envoy.
- From 1.10.x nothing else is needed. If you run 1.8.x, read the 1.9.0 notes first.

Full notes: [1.11.0, who should upgrade and upgrade](releases/1.11.0.md#upgrade).

## 1.12.0

- Upgrade if your requests can carry an email address, SSN, card number or key in a tool call id, a model name, a type tag, a signature or a media field: these are now scanned. `REFERENCE_FIELD_SCAN=off` restores 1.11.0.
- Upgrade if you read replies from Cohere, Bedrock, Gemini or the Responses API, use Anthropic citations, or keep URLs with a password in your text (`DETECT_PASSWORDS=false` sends them as written). Gemini file uploads are now refused, and a provider 4xx is no longer retried.
- From 1.11.x nothing else is needed. If you set `TELEMETRY_ENDPOINT_URL` with `TELEMETRY_ENABLED=false`, the usage count is no longer sent. Each behaviour change on the release page says how to keep the old behaviour.

Full notes: [1.12.0, who should upgrade and upgrade](releases/1.12.0.md#upgrade).

## 1.13.0

- Upgrade from 1.12.x or earlier in every case: this release has security fixes in policy loading, `/v1/mcp`, request scanning, air-gapped mode, streamed replies and logs. Upgrade also if you run the Envoy `ext_proc` listener, use mTLS with a CA bundle, or send OpenAI-format requests with tools to a Claude host.
- These configurations no longer start: a policies file that cannot be used; a `POLICIES_FILE_PATH` other than the default with no file or an empty one; a key with an undefined role where unlisted keys are served (`default_role` or `FAIL_OPEN`); a role that turns `DOCUMENT_SCAN` on without the `documents` extra; an audit signing key that is not a key; `ENABLE_TIER3_ONNX_NER=true` with a model that cannot be loaded, which includes the stock container image, because it has no `ner` extra; a custom pattern with `:` in its name when `REDIS_URL` is set. The release page has the fix for each.
- These requests are now refused: on `/v1/mcp`, a key without a role when a policies file is loaded, a request that fails the identity check or a rate limit, a role list in a bad form, a URL in an object key that the egress policy denies, and every tool when OPA gives no policy; a token whose issuer is not exactly a configured one; a text over the local name model's limit (`ONNX_MAX_WINDOWS_PER_TEXT`), or a failure of that model, under `FAIL_CLOSED`; upstreams named by the client in air-gapped mode; a user name or password in a client's base URL. `compliance-report --audit-log` without `--pubkey-file` exits `1`.
- This output changed: `llm_shield_tokens_total` has limits on its labels (`METRICS_MAX_MODEL_LABELS`, `METRICS_MAX_VIRTUAL_KEY_LABELS`); `chain_valid` is `null` and `chain_status` says why when signatures were not checked; error spans have `error.type` and no `exception` event; the model name in audit records is cleaned; NaN in a rewritten stream event is `null`; `logprobs` are removed beside a text the proxy changed; one JSON body sent to a stream request arrives whole; `127.0.0.1` and other local addresses are sent unchanged.
- Passwords and keys after a label, dates of birth and US postal addresses are now replaced. `DETECT_LABELED_SECRETS=false`, `DETECT_DATES_OF_BIRTH=false` and `DETECT_POSTAL_ADDRESSES=false` send them as written.
- The container runs Python 3.15. If you build an image `FROM` ours, check that your packages install on 3.15. The Helm chart now sets `EXPECTED_REPLICAS`, so several replicas without `REDIS_URL` log a warning.

Full notes: [1.13.0, who should upgrade and upgrade](releases/1.13.0.md#upgrade).
