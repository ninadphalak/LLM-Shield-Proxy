# Tamper-Evident Audit Logging with Hash Chaining

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The proxy links every audit event cryptographically to the previous event using a SHA-256 hash chain and signs them with an Ed25519 key. This provides **tamper evidence** (detecting edits, insertions, or reordering). It does not natively provide Write-Once-Read-Many (WORM) storage.

## How It Works
The proxy operates in different durability modes depending on your availability versus audit completeness requirements.

| Mode | Behavior | Persistence |
| :--- | :--- | :--- |
| `best_effort` (default) | Non-blocking. If the audit queue fills up, events are dropped to preserve proxy latency. | stdout only |
| `durable` | Blocks the request until the audit event is appended to disk. | Appended and `fsync`'d to local JSONL |
| `required` | Same as `durable`, but treats any audit failure (e.g., disk full) as an immediate HTTP 500 request failure. | Appended and `fsync`'d to local JSONL |

## What the Counts Mean
The `PII_REDACTION_EVENT` record of a provider request (a `POST` with a JSON object) holds the values replaced in the body of that request: `entity_breakdown` by type, and `total_entities_redacted` as the sum.

* A value counts once per request, however often the request repeats it.
* A value that an earlier request of the session already sent counts again when it is replaced again. Chat clients send the whole conversation each time, so the same address counts in each turn. Do not add the records of a session up to get the number of different values.
* The count is the same with an `X-Session-ID` header and without one.
* A value in both the system prompt and a user message has two stand-ins and counts twice.
* With the masking modes `SCRUB`, `HMAC` and `STATELESS_CRYPTO` every occurrence counts, except for values in system prompts and tool definitions under `STATELESS_CRYPTO`, which count once.
* Values found in the URL or in a header are not in this count. They have records of their own. Other methods, such as `PUT`, have a `PROXY_TRAFFIC_EVENT` without counts. Values that `ENABLE_RESPONSE_PII_REDACTION` replaces in a reply are not in it either.

The metric `llm_shield_pii_redacted_total` is the sum of these counts, by `entity_type`. `/v1/guard/redact` counts differently: only the values that are new in the session. See [LiteLLM integration](../litellm-integration.md).

Up to 1.12.0 a request with an `X-Session-ID` header recorded the running total of its session, and the metric added that total for each request.

## Refused Keys and Policy Changes
* **`ACCESS_REFUSED`**: a request to a provider route, `/v1/guard/*` or `/v1/mcp` was refused because of its key. `reason` is `no_key` or `unknown_key` (HTTP 401), or `key_without_role` (HTTP 403). `route` is the route's fixed name, not the path the client sent. `virtual_key_id` is the fingerprint of the value the key check compared, without `Bearer`, so you can see that a removed key is still tried. Nothing else of that value is written.
* `/v1/mcp` reads a key from `X-Shield-Virtual-Key` or `Authorization: Bearer` only. A key sent to it in another header or form is `no_key`. The other routes also read the provider key headers, such as `x-api-key`, and take an `Authorization` value with another scheme, such as `Basic`, as it is.
* Someone who can read the log can test a guess of a refused value against its fingerprint, so protect the log as you protect the place where the keys are kept.
* One process writes at most 60 of these records a minute, and at most 5 for one fingerprint. So a flood of wrong keys cannot fill the disk, and a client that retries one key does not hide the others. Requests without a key count as one fingerprint. There is no setting for this. `not_recorded` in the next record is the number left out before it. That number is lost if the process stops before the next record. The metric `llm_shield_access_refused_total` counts every refusal by `route` and `reason`.
* **`POLICY_CHANGED`**: a changed `policies.yaml` is in force. `old_digest` and `new_digest` are the SHA-256 of the old and the new file, as `sha256sum policies.yaml` prints it. The content is not written. Each worker process applies the file itself and writes its own record. If the record cannot be written, the new policy still applies and the proxy logs an error. The `PROXY_STARTUP` and `PROXY_RESUME` records hold the digest in force at the start as `policies_digest`, or `null` without a file.
* An allowed or forbidden tool call on `/v1/mcp` has a record too. See [MCP tool governance](../../guides/mcp-tool-governance.md).
* A change of `config.yaml` or `.env` has no record. A request refused by the agent identity check has no record.
* No record holds the caller's IP address. Look the request id up in the access log of your load balancer.
* With `durable` or `required`, a request whose `ACCESS_REFUSED` or `mcp_tool_allowed` record cannot be written is answered with HTTP 500. A refused request stays refused, and the tool call is not sent. In a JSON-RPC batch only the call whose record cannot be written fails, with error `-32000` and a message that says whether the call was sent; the results of the other calls are returned.

## Configuration Flags

```dotenv
AUDIT_DURABILITY=durable
AUDIT_DURABLE_PATH=/var/lib/llm-shield/audit-{instance_id}-{pid}.jsonl
AUDIT_DURABLE_FSYNC=true
AUDIT_SIGNING_KEY_FILE=/run/secrets/llm-shield-audit-ed25519.pem
```

## Implementation Details & Edge Cases
* **Process Separation:** Every worker process (`{pid}`) must maintain its own file. Mixing hash chains in a single file invalidates the continuity of all chains.
* **Restart Recovery:** On restart, the proxy reads the last record in the file to resume the hash chain. Corrupted tails will crash the proxy rather than silently starting a new chain.
* **Rotation:** Rename the file while the proxy runs. The next record starts a new file that continues the chain. See [Immutable Retention and Checkpoints](/docs/immutable-retention).
* **Signing key change:** After a restart with a new key, the chain continues with a `PROXY_RESUME` record signed with the new key. Its `previous_public_key_fingerprint` names the old key.

## Verification
Use the bundled CLI to verify the chain offline:
```bash
llm-shield-proxy audit-verify \
  --audit-log /var/lib/llm-shield/audit-123.jsonl \
  --pubkey-file audit-public-key.pem
```
*If you omit the public key, the CLI checks only that the unkeyed hash chain is continuous, which provides no authenticity. It prints `NOT VERIFIED: continuity only` and exits `1`.*

After a rotation, give all files of the log after `--audit-log`, or give one file and the checkpoint before it with `--checkpoint`. A rotated file alone exits `1`, because the records it continues are missing. After a key change, give each public key after `--pubkey-file`.

## FAQ

**Q: If the file is hash-chained, is it WORM compliant?**
A: No. Hash chaining only proves tamper-evidence *if the records are present*. An attacker can delete the file or truncate the tail end of the log without breaking the math of the remaining records. You must ship these logs to true WORM storage (e.g., S3 Object Lock) to establish compliance.

## Practical Effect
Verification detects a changed, inserted, moved or missing record inside a stored log, as long as nobody else holds the signing key. It detects records cut from the end only when a checkpoint names them. [What the commands detect](/docs/immutable-retention#what-the-commands-detect) lists each case.

## Related Tests
Tests: `tests/test_audit_durability.py`, `tests/test_audit_signing.py`, `tests/test_audit_rotation.py`.
