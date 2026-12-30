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

- **Some numbers that 1.12.0 replaced are now sent as written by default**: an SSN without dashes, a Turkish ID, PESEL or BSN with no label, an 8-digit phone number, an international number in one run with no `+`, and numbers after a label the proxy does not know, such as `TCKN:`, `AHV` or `KvK-nummer`. `REDACT_LOOKALIKES=true` replaces them as before. See [points to check](releases/1.13.0.md#points-to-check-after-the-upgrade).
- Upgrade in every case: this release has security fixes in policy loading, `/v1/mcp`, request scanning, air-gapped mode, replies and logs. Upgrade also if you run the Envoy `ext_proc` listener, use mTLS with a CA bundle, or send OpenAI-format requests with tools to a Claude host.
- These configurations no longer start: a policies file that cannot be used; a `POLICIES_FILE_PATH` other than the default with no file or an empty one; a key with an undefined role where unlisted keys are served (`default_role` or `FAIL_OPEN`); a role that turns `DOCUMENT_SCAN` on without the `documents` extra; an audit signing key that is not a key; `ENABLE_TIER3_ONNX_NER=true` with a model that cannot be loaded, which includes the stock container image, because it has no `ner` extra; a custom pattern with `:` in its name when `REDIS_URL` is set; a role with a setting name that is misspelled or in the wrong case, or with a word its setting does not take; `HMAC` masking without `SHIELD_WATERMARK_SECRET`; a `SHIELD_DEFAULT_MASKING_MODE` that is not a mode, or is empty. With several workers, a refused start now exits with status 2 in more cases. The release page has the fix for each.
- These requests are now refused: on `/v1/mcp`, a key without a role when a policies file is loaded, a request that fails the identity check or a rate limit, a role list in a bad form, a call that the tool rules of the policies file do not allow, a URL that the egress policy or the stricter URL check denies, and every tool when OPA gives no policy or OPA, Vault or Redis holds no key the proxy reads; a wrong value in `X-Shield-Virtual-Key` on any route; a token whose issuer is not exactly a configured one; a text over the local name model's limit (`ONNX_MAX_WINDOWS_PER_TEXT`), or a failure of that model, under `FAIL_CLOSED`; upstreams named by the client in air-gapped mode; a user name or password in a client's base URL; on `/v1/mcp`, a request that is not a `POST` (405); a path under one of the proxy's own routes that no route serves (404). `compliance-report --audit-log` without `--pubkey-file` exits `1`.
- The MCP tool rules of the policies file now apply on `/v1/mcp`. Read `allowed_tools`, `blocked_tools`, `allowed_resources` and the egress keys of your roles before you upgrade.
- With OPA or Vault, the proxy waits `RBAC_FETCH_TIMEOUT_SECONDS` (default `0.5`) for an answer. By default an expired tool policy is asked for again before it is used, and a call with no answer is denied. `RBAC_MAX_POLICY_AGE_SECONDS` (default `0`, fail closed) can keep the last policy during an outage. MCP servers now get `Accept: application/json, text/event-stream`.
- With `ENABLE_RESPONSE_PII_REDACTION=true`, a number or hash that the request sent as written now stays in the reply, and a marker in the place of a JSON number is a string.
- New sessions get different phone stand-ins, written like the number. `PHONE_STAND_IN_KEEPS_PREFIX` (default off) keeps the country code and, outside the US and Canada, one national digit.
- A replaced value inside a reply's URL now shows a placeholder. No setting. A value that a label gave away is now replaced wherever it appears in the request and session.
- Envoy `ext_proc`: keep `failure_mode_allow: false` and `response_header_mode: SEND`. An error in the listener is now a `500`.
- The agent loop breaker counts only answered agent steps. A call that times out is sent once. The provider's CORS headers are no longer passed on: list your browser origins in `CORS_ALLOWED_ORIGINS`.
- Helm: do not use `--reuse-values` for this upgrade, because it stops with an error. Pass your values with `-f`, or use `--reset-then-reuse-values`. Remove `PORT` from `extraEnv`. The Envoy socket moved to `/var/run/llm-shield/envoy/ext_proc.sock`. `image.tag` is now empty by default and means the release of the chart; it was `latest`. The container's file system is now read-only, except `/tmp`: mount a disk for a file you want to keep.
- This output changed: `llm_shield_tokens_total` has limits on its labels (`METRICS_MAX_MODEL_LABELS`, `METRICS_MAX_VIRTUAL_KEY_LABELS`); `chain_valid` is `null` and `chain_status` says why when signatures were not checked; error spans have `error.type` and no `exception` event; the model name in audit records is cleaned; NaN in a rewritten stream event is `null`; `logprobs` are removed beside a text the proxy changed; one JSON body sent to a stream request arrives whole; `127.0.0.1` and other local addresses are sent unchanged; audit counts are per request, `applied_role_name` holds the role's name, and new audit records are written; the web framework's own spans are gone.
- Passwords and keys after a label, dates of birth and US postal addresses are now replaced. `DETECT_LABELED_SECRETS=false`, `DETECT_DATES_OF_BIRTH=false` and `DETECT_POSTAL_ADDRESSES=false` send them as written.
- `orjson` is no longer installed with the proxy.
- With the local name model on, the proxy sets `ORT_DISABLE_TELEMETRY=1`, which switches off the usage reporting of ONNX Runtime. No setting turns it on.
- The Helm chart now sets `EXPECTED_REPLICAS`, so several replicas without `REDIS_URL` log a warning.

Full notes: [1.13.0, who should upgrade and upgrade](releases/1.13.0.md#upgrade).

## 1.14.0

- **If you use roles in a policies file, check the file before you upgrade.** A wrong value in a role now stops the start, and a switch written as `"false"`, `"off"`, `"no"` or `"0"` in quotes is now off, where it counted as on. The new command `check-policies` checks the file and starts nothing. Run it with 1.14.0, in an environment of its own:

```bash
pipx run --spec llm-shield-proxy==1.14.0 llm-shield-proxy check-policies policies.yaml
```

Exit status 2 and one line say what stops the start. Exit status 0 means the start accepts the file, and the lines after `OK:` are the warnings. The release page says how to do this without pipx.

- With `ENABLE_VAULT_SECRETS=true` and `INSECURE_SKIP_VERIFY=true`, a `CA_BUNDLE_FILE` that is missing or is not PEM now stops the start. Fix the path or remove the setting. The Vault client now trusts the certificates of `CA_BUNDLE_FILE` too.
- New sessions get different IBAN stand-ins: an IBAN of the same country, where it was always a British one. No setting.
- From 1.13.x nothing else is needed.

Full notes: [1.14.0, check the policies file](releases/1.14.0.md#check-the-policies-file-before-the-upgrade).

## 1.15.0

- With the default settings, one thing changes in what the provider receives: a function signature in code, such as `def login(user, password=None):`, is sent as written. No setting.
- With `ENABLE_RESPONSE_PII_REDACTION=true`, a streamed reply shows a marker such as `[PASSWORD_REDACTED]` where the model writes a password, a key or a date of birth after its label, as a whole reply does. `REDACTION_ALLOW_VALUES` and `REDACTION_DISABLED_TYPES` make exceptions, for requests too.
- If your gateway calls `/v1/guard/rehydrate/stream` with that setting on, the `carry` it returns can be longer. Send it back unchanged, as before.
- With `ENABLE_TIER3_ONNX_NER=true` and more than one worker, the idle threads of the name model sleep at once. `ONNX_ALLOW_SPINNING=true` brings the old behaviour back. If you start several workers with `uvicorn` or gunicorn directly, set `ONNX_ALLOW_SPINNING=false`.
- From 1.14.x nothing else is needed.

Full notes: [1.15.0](releases/1.15.0.md#upgrade).

## 1.16.0

- **Check your provider keys.** If `UPSTREAM_BASE_URL` is not set and the proxy has `ANTHROPIC_API_KEY` or `GEMINI_API_KEY`, the path of each request now decides its provider. Set `UPSTREAM_BASE_URL` to send every request to one address.
- **Check the TLS settings.** Give `TLS_CERT_FILE` and `TLS_KEY_FILE` together, or unset both and `CLIENT_CA_FILE` to serve plain HTTP. With only part of them, the proxy will not start. This holds for a Helm release and for the `--tls-cert-file`, `--tls-key-file` and `--client-ca-file` options too.
- **Check your `.env` file before you use `SHIELD_PROFILE=strict`.** Remove an `UNMAPPED_BLOB_POLICY=warn` line copied from an older `.env.example`. It switches off half of `strict`.
- **Follow-up turns in the Responses API keep their values.** For a request without `X-Session-ID`, they are kept for 8 hours after their last use. With more than one process, set `REDIS_URL`. A follow-up turn whose earlier values are gone is refused with HTTP 400; `EXPIRED_TURN_POLICY=answer` answers it. `KEEP_VALUES_FOR_NEXT_TURN=false` turns all of this off.
- **Check your monitoring.** `GET /readyz` shows `"redis": "disabled"` when `REDIS_URL` is not set, where it showed `"ok"`. A missing provider key is HTTP 400, not 500. Token totals can rise, because more replies are counted.
- **If you scan replies** (`ENABLE_RESPONSE_PII_REDACTION=true`), a reply whose scan fails is stopped under `SHIELD_FAILURE_MODE=FAIL_CLOSED`, the default.
- The release page lists the smaller changes. From 1.15.x nothing else is needed.

Full notes: [1.16.0](releases/1.16.0.md#upgrade).

## 1.17.0

- **You need to change nothing.** No setting is added, renamed or removed, and a set-up that starts on 1.16.0 starts on 1.17.0.
- **Characters written as `\uXXXX` are read as those characters.** A value that holds them is replaced whole. A text with such escapes, or JSON text that writes a slash as `\/`, is scanned a second time and takes longer. No setting.
- **Values written with JSON escapes come back as the value itself** in the arguments of a tool call and in a reply that is JSON. If your own code removes escapes from these values, check that it still does what you want.
- **If you use Redis**, a session that 1.16.0 stored can still be restored. Upgrade all replicas together.
- From 1.16.x nothing else is needed.

Full notes: [1.17.0](releases/1.17.0.md#upgrade).
