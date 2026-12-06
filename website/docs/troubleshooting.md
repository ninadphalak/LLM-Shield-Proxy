[⬅️ Back to README](/)

# Troubleshooting

This guide explains common startup and traffic failures.

## Common Fail-Closed Configurations

LLM-Shield-Proxy defaults to a strict `FAIL_CLOSED` posture for core security dependencies. If a required dependency is unreachable, the proxy drops the request rather than bypassing the security check.

### 1. Redis Connection Drops
If `REDIS_URL` is set and the Redis server becomes unreachable, the proxy cannot store or read the mappings from made-up values back to the real ones. It answers `503 Service Unavailable` rather than send unmasked data to the provider. This holds for the default masking mode, `SHIELD_DEFAULT_MASKING_MODE=SYNTHETIC`.
* **Fix:** Verify `REDIS_URL` and network connectivity. For local testing without Redis, leave `REDIS_URL` unset: the proxy then keeps the mappings in its own memory.

### 2. Missing Upstream API Key
The proxy does not route traffic if it has no key for the upstream provider. It answers HTTP 500 with `Upstream provider API Key is missing in proxy configuration.` followed by the setting to set. Set the provider's own key (`OPENAI_API_KEY` for `api.openai.com`) or `UPSTREAM_API_KEY`. The start-up summary line `Provider key set:` says `yes` or `no`.

### 3. Audit Logging Failures
If `AUDIT_DURABILITY` is set to `required` (mandatory for strict compliance) and the local disk is full or the file path is unwritable, the proxy will fail the request.
* **Fix:** Ensure the proxy process has write access to the configured `AUDIT_DURABLE_PATH`. For local development, you can use the default `best_effort` mode which writes to `stdout` and drops logs if the internal queue is full.

## Checking Name Redaction Status
Name (PERSON) redaction requires an ONNX NER model and is otherwise completely inactive. You can verify whether name redaction is active using the health endpoints or the compliance pack:
*   `/health` and `/livez` return `name_redaction: ok` or `name_redaction: unavailable`. 
*   `/readyz` reports the same under `components` and includes a `warnings[]` entry naming the affected policy profiles if inactive.
*   The compliance pack includes a "Redaction Coverage In Force" section and a `redaction_coverage.json` file.
*   **Note:** A status of `name_redaction: unavailable` does not fail readiness checks (the pod stays healthy) because most deployments run without a model.

## Kubernetes Deployment Issues

### The `readOnlyRootFilesystem` Warning
The official Helm chart enforces `readOnlyRootFilesystem: true` in the pod's `securityContext` to prevent container breakout attacks. 

LLM-Shield-Proxy operates entirely in memory and logs to `stdout` by default, making it fully compatible with a read-only filesystem.

**If you encounter "Read-only file system" errors:**
You have likely configured the proxy to write files locally (e.g., setting a local `AUDIT_DURABLE_PATH` for audit logs). You must mount an `emptyDir` or Persistent Volume to that specific path in your Kubernetes deployment. Do not disable `readOnlyRootFilesystem`.
