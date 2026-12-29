[⬅️ Back to README](/)

# Troubleshooting

This guide explains common startup and traffic failures.

## Common Fail-Closed Configurations

LLM-Shield-Proxy defaults to a strict `FAIL_CLOSED` posture for core security dependencies. If a required dependency is unreachable, the proxy drops the request rather than bypassing the security check.

### 1. Redis Connection Drops
If `REDIS_URL` is set and the Redis server becomes unreachable, the proxy cannot store or read the mappings from made-up values back to the real ones. It answers `503 Service Unavailable` rather than send unmasked data to the provider. This holds for the default masking mode, `SHIELD_DEFAULT_MASKING_MODE=SYNTHETIC`.
* **Fix:** Verify `REDIS_URL` and network connectivity. For local testing without Redis, leave `REDIS_URL` unset: the proxy then keeps the mappings in its own memory.

### 2. Missing Upstream API Key
The proxy does not send a request on when it has no key for the provider. It answers HTTP 400 with the code `provider_key_missing` (HTTP 500 up to 1.15.0), and the message names the setting to set.

| Message | What it means | What to do |
|---|---|---|
| `Upstream provider API Key is missing in proxy configuration` | All requests go to one address, and there is no key for it. | Set the provider's own key (`OPENAI_API_KEY` for `api.openai.com`) or `UPSTREAM_API_KEY`. |
| `... is a path of Anthropic, and the proxy has no Anthropic key` (or OpenAI, or Gemini) | The path picks the provider, and the proxy has no key for that one. | Set the key the message names, or set `UPSTREAM_BASE_URL` to send every request to one address. |

From 1.16.0 on, the path of a request picks the provider when `UPSTREAM_BASE_URL` is not set and the proxy has an Anthropic or Gemini key, or `EXTRA_PROVIDERS` (see [Several providers on one proxy](deployment.md#several-providers-on-one-proxy)). Without those, a path that only Anthropic or only Gemini has gets the same `provider_key_missing` refusal, and nothing is sent. A path that the proxy cannot place gets HTTP 400 with the code `no_provider_for_path`. Check the client's base URL: it ends in `/v1` for the OpenAI SDK and has no path for the Anthropic and Gemini SDKs.

A [model server of your own](proxy.md#a-model-server-of-your-own-ollama-vllm-lm-studio) at a local address needs no key from 1.16.0 on. The start-up summary line `Provider key set:` says `yes` or `no`.

### 3. Audit Logging Failures
If `AUDIT_DURABILITY` is set to `required` (mandatory for strict compliance) and the local disk is full or the file path is unwritable, the proxy will fail the request.
* **Fix:** Ensure the proxy process has write access to the configured `AUDIT_DURABLE_PATH`. For local development, you can use the default `best_effort` mode which writes to `stdout` and drops logs if the internal queue is full.

## Refused requests and a port in use

| What you see | What it means | What to do |
|---|---|---|
| `401` with `Invalid Proxy API Key` | The key your client sent is not in `VALID_VIRTUAL_KEYS`. | Send a key that is listed there. |
| `403` with `Unauthorized virtual key` | The key is accepted, but `policies.yaml` gives it no role and sets no `default_role`. | [Map the key to a role, or set `default_role`](policies.md#client-keys-and-roles). |
| The start fails with `error while attempting to bind on address` (exit status 3) | Another program holds the port. | Stop it, or start with another port: `llm-shield-proxy --port 8001`. |

## Behind a gateway (guard API)

A gateway such as LiteLLM calls `/v1/guard/redact` and `/v1/guard/rehydrate` and shows its
user only the status code. The Shield's log says more. See also
[Running behind LiteLLM](./features/litellm-integration.md).

| What you see | What it means | What to do |
|---|---|---|
| The gateway reports `413` | One call was over `GUARD_MAX_TEXTS_PER_REQUEST` (4096), `GUARD_MAX_TOTAL_TEXT_CHARS` (8,000,000), `MAX_PAYLOAD_SIZE_BYTES`, `PAYLOAD_MAX_SCAN_CHARS`, `ONNX_MAX_WINDOWS_PER_TEXT` (one text too long for the local name model) or `VAULT_MAX_ENTRIES_PER_SESSION`. The Shield logs a WARNING line naming the setting and its value, at most one a minute for each route and setting. | Raise that setting and restart. |
| The gateway reports `404` for every call | The gateway's base URL ends in `/v1`, so it calls `/v1/v1/guard/...`. Before 1.9.0 the Shield answered `500`, or passed the call to the provider when a provider key was set. | Use the Shield's root URL, without `/v1`. |
| Replies sometimes hold made-up values | The restore reached a process without the stored values: another worker or replica, a restart, or eviction. `llm_shield_guard_restore_without_vault_total` counts it. | Set `REDIS_URL`. |
| A streamed reply stops part-way with `429` | `ENABLE_RATE_LIMITING=true` and the stream calls passed their own bucket. | Raise `GUARD_STREAM_RATE_LIMIT_RPM` and `GUARD_STREAM_RATE_LIMIT_BURST`. |
| Large guard calls are slow or the gateway times out, while `/livez` answers fast | Each process works on `GUARD_MAX_CONCURRENT_BATCHES` (2) redact or rehydrate batches or stream steps of more than `GUARD_SMALL_BATCH_MAX_CHARS` (1,000,000) characters at once; the other large ones wait their turn. Smaller batches and stream steps do not wait. LiteLLM waits at most 10 s for each call and cannot be set to wait longer. | Send smaller batches, or add processes or replicas with `REDIS_URL`. If your gateway lets you, raise its timeout. Raising `GUARD_MAX_CONCURRENT_BATCHES` adds little speed, because the batches of one process share one Python interpreter lock. |
| A streamed reply stops part-way with "unreachable" | The Shield restarted or was too slow during the stream. | Run more than one replica with `REDIS_URL`. |

## Checking Name Redaction Status
Name (PERSON) redaction needs a local ONNX model, or a name service you run and set in `NER_PLUGIN_URL` (1.13.0 or later). With neither, it is completely inactive. You can verify whether name redaction is active using the health endpoints or the compliance pack:
*   `/health` and `/livez` return `name_redaction: ok` or `name_redaction: unavailable`. 
*   `/readyz` reports the same under `components` and includes a `warnings[]` entry if inactive. The entry names detector profiles (`global_strict`, and any from `CUSTOM_REGEX_PATH`), not the roles in `policies.yaml`.
*   The compliance pack includes a "Redaction Coverage In Force" section and a `redaction_coverage.json` file.
*   **Note:** A status of `name_redaction: unavailable` does not fail readiness checks (the pod stays healthy) because most deployments run without a model.

## Kubernetes Deployment Issues

### "The Envoy ext_proc listener could not start"
The proxy may not set the mode of the folder that holds the listener's socket, usually because
Kubernetes made the folder as root. If no Envoy uses the proxy, set `ENABLE_EXT_PROC=false` (in the
Helm chart `extProc.enabled=false`). Otherwise point `EXT_PROC_SOCK_PATH` at a subfolder that does
not exist yet, such as `/var/run/llm-shield/envoy/ext_proc.sock`, and give Envoy the same path. The
Helm chart sets this path itself; up to release 1.12.0 it did not, and a default install did not start.

### The `readOnlyRootFilesystem` Warning
The official Helm chart enforces `readOnlyRootFilesystem: true` in the pod's `securityContext` to prevent container breakout attacks. 

LLM-Shield-Proxy operates entirely in memory and logs to `stdout` by default, making it fully compatible with a read-only filesystem.

**If you encounter "Read-only file system" errors:**
You have likely configured the proxy to write files locally (e.g., setting a local `AUDIT_DURABLE_PATH` for audit logs). Mount a Persistent Volume at that folder with the chart's `extraVolumes` and `extraVolumeMounts`, as in [Files and disks](deployment.md#files-and-disks). An `emptyDir` works too, but its files are deleted with the pod. Do not disable `readOnlyRootFilesystem`.
