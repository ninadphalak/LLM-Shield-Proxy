# Applied Role Name in Audit Events

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **Applied Role Name in Audit Events** feature records the specific RBAC role (e.g., `role_data_scientist`) that was used to authorize a request. This provides correlation metadata in the audit log to connect a proxy decision back to the specific policy that governed it.

## How It Works
The proxy looks the caller's key up in [`policies.yaml`](../../policies.md) before it reads the request. The audit records of that request then carry two fields:

- `virtual_key_id`: the fingerprint of the key. It is never the key.
- `applied_role_name`: the role that applied.

| `applied_role_name` | What applied |
| :--- | :--- |
| The role's name, such as `role_data_scientist` | The key is listed under `virtual_keys`. The name is the one under `roles`, or the role's own `role_name` if it sets one. |
| `default_role` | The key is not listed. The role that `default_role` names applied. |
| `global_env` | No role applied. There is no policies file, or the key is not listed, there is no `default_role` and `SHIELD_FAILURE_MODE` is `FAIL_OPEN`. |
| The same fingerprint as `virtual_key_id` | The key is listed, but the role's name is not written to the log. See below. |

```mermaid
flowchart TD
    A[Request with a virtual key] --> B(Look up the key in policies.yaml)
    B --> C[role_data_scientist]
    C --> D[Scan and forward the request]
    D --> E[Audit record: applied_role_name and virtual_key_id]
```

The field is on `PII_REDACTION_EVENT`, `PROXY_TRAFFIC_EVENT`, and the retry, failover, breaker, blast-radius, token and canary records. The `mcp_egress_policy_violation` records of `/v1/mcp` have it under `details`. There, the `role_name` that Redis, OPA or Vault gives for the tool rules is used first.

## Performance Profile
- **Overhead:** Extracting context and appending a string field to audit events introduces negligible overhead.

## Configuration Flags
No separate flag enables this field. It appears automatically on instrumented event paths whenever a role is successfully resolved.

## Implementation Details & Edge Cases
* **Names That Are Not Written:** A role's name is your own text, and it is written as it is, except in these cases. Then the field holds the key's fingerprint:
  * it is a key listed under `virtual_keys`, or it contains a key from `VALID_VIRTUAL_KEYS`;
  * it starts with `sk-`, or contains an AWS access key id, a GitHub token (`ghp_`, `github_pat_`), a Slack token, a JWT or a private key block;
  * it contains an email address, an SSN written with dashes, a phone number with separators or a `+`, a card number in groups, an IBAN or a UK National Insurance number, also inside percent-encoded or base64 text;
  * it is longer than 128 characters.

  Other keys, bare digits, IP addresses and people's names are written. Do not put them in a role's name. The same rule applies to a `role_name` from Redis, OPA or Vault.
* **Up to 1.12.0:** The field held the key's fingerprint for every listed key. The fingerprint is still in `virtual_key_id`.
* **Identity Evidence:** This field only records the *applied* role. It does not prove the true identity of the caller or prevent impersonation if the `virtual_key_id` was compromised.

## FAQ

**Q: Why is this important for SOC 2?**
A: Recording the `applied_role_name` connects an observed system action to the specific policy version active at that time. Auditors still require separate evidence that the policy itself was approved, configured correctly, and mapped to the right users.

## Practical Effect
Supported audit events include the role name resolved at the decision boundary. This helps trace an event to a policy, but does not independently establish non-repudiation or identity mapping.

## Related Tests
Tests: [`tests/test_policy_engine.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_policy_engine.py).
