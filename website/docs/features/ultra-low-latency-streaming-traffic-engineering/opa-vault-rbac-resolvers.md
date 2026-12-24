# OPA & Vault RBAC Resolvers

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The proxy includes asynchronous policy resolvers for **Open Policy Agent (OPA)** and **HashiCorp Vault**. These resolvers supply allow/deny data for tool-call governance. To prevent remote policy engines from adding latency to every request, the proxy keeps each key's policy in memory for `RBAC_CACHE_TTL_SECONDS`.

## How It Works
Querying an external policy server on the critical path adds unacceptable first-byte latency. The proxy asks once per key and cache period, and answers the other calls from memory.

1. **Snapshot Replacement:** Resolved tenant policies are stored in a local, read-only memory snapshot. 
2. **Expired policy:** When a policy is older than `RBAC_CACHE_TTL_SECONDS`, the next call for that key waits while the proxy asks OPA or Vault, and follows the answer. Calls that arrive meanwhile wait for the same answer. When the fetch fails, the call is denied.
3. **Network Deadlines:** A call waits up to `RBAC_FETCH_TIMEOUT_SECONDS` (default half a second) for OPA or Vault, for a key with no policy in memory too.
4. **Optional background refresh:** With `RBAC_MAX_POLICY_AGE_SECONDS` above `RBAC_CACHE_TTL_SECONDS`, an expired policy younger than that age is still used, and the proxy asks again in the background. This is off by default, because it does not fail closed. See [keeping the last policy](#keeping-the-last-policy-during-an-outage).

```mermaid
flowchart TD
    A[Incoming Tool-Call Request] --> B{Policy in memory?}
    B -->|No| C[Ask OPA/Vault and wait]
    B -->|Yes| E{Older than the cache time?}
    E -->|No| F[Use the policy]
    E -->|Yes, default| C
    E -->|Yes, and younger than a maximum age you set| G[Use the policy and ask in the background]
    C -->|Policy| F
    C -->|No policy, error or timeout| D[Deny every tool]
```

## Performance Profile
- **Overhead:** With the defaults, one call per key and cache period (5 minutes) waits for the answer of OPA or Vault. Other calls use the policy in memory.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `OPA_URL` | The URL to your OPA server. | [View in deployment.md](/docs/deployment) |
| `ENABLE_VAULT_SECRETS` | Set to `True` to activate Vault integration. | [View in deployment.md](/docs/deployment) |
| `VAULT_ADDR` | The HashiCorp Vault server address. | [View in deployment.md](/docs/deployment) |
| `VAULT_TOKEN` | The HashiCorp Vault authentication token. | [View in deployment.md](/docs/deployment) |
| `RBAC_CACHE_TTL_SECONDS` | How long a policy remains fresh before the proxy asks OPA or Vault again (default `300`). | [View in deployment.md](/docs/deployment) |
| `RBAC_FETCH_TIMEOUT_SECONDS` | How long the proxy waits for OPA or Vault to answer (default `0.5`, at most `60`). | This page |
| `RBAC_MAX_POLICY_AGE_SECONDS` | `0` (default) fails closed: an expired policy is not used when OPA or Vault does not answer. A value above `RBAC_CACHE_TTL_SECONDS` keeps the last policy in use up to that age. Tools taken away during an outage then stay usable up to that age. A lower value counts as `0`. | [Below](#keeping-the-last-policy-during-an-outage) |

## Implementation Details & Edge Cases
* **Duplicate Refresh Control:** Calls that arrive together for one key ask OPA or Vault once.
* **OPA or Vault does not answer:** When there is no connection, no answer in time or a 5xx status, a policy within `RBAC_CACHE_TTL_SECONDS` stays in use until that time ends. After that, and for a key with no policy in memory, every tool is denied. The denial is kept for 5 seconds. The first call after that is still denied while the proxy asks again, and later calls get the new answer. Each failed try writes an `rbac_fetch_failure` audit event. This holds with `SHIELD_FAILURE_MODE=FAIL_OPEN` too.
* **OPA or Vault answers without a policy:** The key is denied from that answer on, whatever policy it had. This holds for a removed key (404 from Vault, no `result` from OPA), for any other error status below 500, such as 403 for an expired Vault token, and for an answer that cannot be read. A denied key stays denied while OPA or Vault does not answer.
* **OPA answers:** The policy is the object under `result` in OPA's answer. An answer with no `result` (OPA leaves it out when the decision is undefined) or with a `result` that is not an object holds no policy. The key is then denied every tool, as when OPA answers with an error status below 500 or sends JSON that does not parse. This holds with `SHIELD_FAILURE_MODE=FAIL_OPEN` too. The audit event `rbac_fetch_failure` names the cause. The denial is kept for 5 seconds. The first call after that is still denied while the proxy asks OPA again, and later calls get the new answer. An empty object (`"result": {}`) is a policy with empty lists, and `MCP_EMPTY_ALLOWLIST_MODE` decides what it allows. To give keys without a rule a policy of their own, add a default to the Rego rule that `OPA_URL` points at, for example `default policy := {"allowed_tools": [], "blocked_tools": ["delete_all"]}`.
* **OPA answers with other keys:** The proxy reads these keys of `result`: `allowed_tools`, `blocked_tools`, `allowed_resources`, `egress_mode`, `allowed_domains`, `additional_denied_cidrs` and `role_name`. When `result` holds keys but none of these, for example a misspelled `allow_tools` or `{"allow": true}`, it is not a policy and the key is denied every tool, as above. When it holds at least one of them, it is a policy and the other keys are ignored, so a misspelled key beside a correct one is not reported. A `null` in `allowed_tools` or `blocked_tools` denies every tool. A `null` in one of the other keys counts as no key.
* **Policies stored in Vault or Redis:** The same rule holds for the `policy` object in Vault (`secret/data/shield/tenant/<key>`) and for the JSON object in Redis (`shield:rbac:<key>`): when it holds keys but none that the proxy reads, the key is denied every tool and an `rbac_fetch_failure` audit event names the cause. An empty object (`{}`) is still a policy with empty lists. A key with no `shield:rbac:<key>` in Redis gets the tool rules of its role in `policies.yaml`, or empty lists when there is no role. This holds for an entry that was deleted, evicted or flushed too, so deleting it does not take the tools away. To take a key away entirely, remove it from `VALID_VIRTUAL_KEYS` (with `OVERRIDE_CLIENT_AUTH=true`, its caller is then served as `anonymous`). To keep the key and refuse every tool, store `{"allowed_tools": ["none"]}`, a list with one name that no tool has. It refuses every tool in both modes of `MCP_EMPTY_ALLOWLIST_MODE`. `{}` and `{"allowed_tools": []}` do so under `DENY_ALL` only: under `BLOCKLIST_ONLY` they allow every tool. A policy returned by [your own resolver](/docs/guides/mcp-tool-governance#a-resolver-of-your-own) is a role and may hold settings only.
* **Start-up check:** At start the proxy asks OPA for the policy of a probe key, `__mcp_startup_probe__`, and logs a line when that policy has no `allowed_tools` (`CRITICAL` with `BLOCKLIST_ONLY`, `WARNING` with `DENY_ALL`). When OPA gives no policy for the probe key, that line is not logged. An `rbac_fetch_failure` audit event that names the cause is written instead. When the policies file has tool rules, one more warning says that they are not applied, because OPA or Vault answers for every key.
* **Without OPA and Vault:** The start-up lines describe the roles in the policies file: how many of the roles in use (by a key or as `default_role`) have no `allowed_tools`, or a tool list that cannot be read. No line is logged when every role in use lists its tools. Under `DENY_ALL` there is also none when `UPSTREAM_MCP_BASE_URL` is not set and no role has a tool rule; the `MCP:` line of the start-up summary then says that a call that names its own server is refused. When some configured keys have a policy in Redis, one more warning counts the keys that have none and whose role has `allowed_tools`: these get their role's tools from the file.

## Keeping the Last Policy During an Outage

By default the proxy fails closed: when OPA or Vault does not answer and the policy of a key has expired, the key is denied every tool. If your tools must keep working through a short outage, set `RBAC_MAX_POLICY_AGE_SECONDS` above `RBAC_CACHE_TTL_SECONDS`, for example to `900`. **This departs from fail closed.** Decide it as you would decide `SHIELD_FAILURE_MODE=FAIL_OPEN`.

With such a value:

* **What it does:** When there is no connection, no answer in time or a 5xx status, the last policy of the key stays in use until it reaches that age. The age counts from the last answer that gave the policy, and a failed try does not extend it. After that the key is denied. The proxy tries again after 5 seconds, and the audit event of a failed try has `last_policy_kept: true` in its details.
* **What it costs:** Tools you take away during an outage stay usable until the policy reaches that age. The same holds when OPA runs but answers 500 because the rule itself fails: a change that takes tools away has no effect until the rule works or the policy reaches the maximum age, so look for `last_policy_kept` in the audit log after you change a rule.
* **Without an outage:** The first call after the policy expired still uses the old policy, while the proxy asks again in the background.
* **Lowering it later:** Lowering `RBAC_MAX_POLICY_AGE_SECONDS` during an outage does not shorten the time of a policy that is already kept.
* **Taking a tool away at once:** Do not rely on a failing rule. Remove the key from `VALID_VIRTUAL_KEYS`, or let OPA or Vault answer with a policy that does not allow the tool.

An answer without a policy, a removed key and an error status below 500 still deny from that answer on.

## FAQ

**Q: Will users notice a delay if the OPA server is down?**
A: Calls within `RBAC_CACHE_TTL_SECONDS` of the last answer notice nothing. After that a call waits until `RBAC_FETCH_TIMEOUT_SECONDS` is reached and is denied. [Keeping the last policy](#keeping-the-last-policy-during-an-outage) is a choice you make.

**Q: Are Vault tokens or OPA responses logged to the console?**
A: No. The resolver is designed not to log raw tokens or full policy responses.

## Practical Effect
Most calls do not wait for the policy server. A change in OPA or Vault reaches the proxy when the policy in memory expires, so tools you take away can stay usable for up to `RBAC_CACHE_TTL_SECONDS`.

## Related Tests
Tests: [`tests/test_security_hardening.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_security_hardening.py), [`tests/test_a_slow_policy_answer.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_a_slow_policy_answer.py).
