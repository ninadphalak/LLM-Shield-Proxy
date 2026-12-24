# OPA & Vault Stale-While-Revalidate RBAC Resolvers

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The proxy includes asynchronous policy resolvers for **Open Policy Agent (OPA)** and **HashiCorp Vault**. These resolvers supply allow/deny data for tool-call governance. To prevent remote policy engines from adding latency to every request, the proxy uses a stale-while-revalidate caching mechanism.

## How It Works
Querying an external policy server on the critical path adds unacceptable first-byte latency. The proxy uses local caching and asynchronous background fetches.

1. **Snapshot Replacement:** Resolved tenant policies are stored in a local, read-only memory snapshot. 
2. **Asynchronous Background Refresh:** When an incoming request asks for a policy, the proxy checks the cache TTL. If expired, it returns the slightly stale policy to the client immediately while spawning a non-blocking background task to fetch the fresh policy from OPA or Vault.
3. **Network Deadlines:** Uncached queries (e.g., the very first request for a tenant) must wait for the network call. These use strict configured timeouts to prevent hanging the event loop.

```mermaid
flowchart TD
    A[Incoming Tool-Call Request] --> B{Is Virtual Key in Cache?}
    B -->|No| C[Fetch from OPA/Vault synchronously]
    C --> D[Update Cache & Return]
    B -->|Yes| E{Has TTL Expired?}
    E -->|No| F[Return cached policy]
    E -->|Yes| G[Spawn Background Task]
    G --> F
    G -.-> H{In-flight Lock Active?}
    H -->|No| I[Fetch from OPA/Vault async]
    I --> J[Update Cache with New TTL]
    H -->|Yes| K[Discard Duplicate Task]
```

## Performance Profile
- **Overhead:** Background refreshes consume HTTP connections, CPU time, and task scheduler overhead, but do not block the latency-sensitive request path.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `OPA_URL` | The URL to your OPA server. | [View in deployment.md](/docs/deployment) |
| `ENABLE_VAULT_SECRETS` | Set to `True` to activate Vault integration. | [View in deployment.md](/docs/deployment) |
| `VAULT_ADDR` | The HashiCorp Vault server address. | [View in deployment.md](/docs/deployment) |
| `VAULT_TOKEN` | The HashiCorp Vault authentication token. | [View in deployment.md](/docs/deployment) |
| `RBAC_CACHE_TTL_SECONDS` | How long a policy remains fresh before triggering a background revalidation (default `300`). | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Duplicate Refresh Control:** An in-flight lock prevents the proxy from launching multiple concurrent background refreshes for the same tenant key. 
* **Fail-Closed Resilience:** If the background task encounters a network error, it logs an audit event and sets a short retry window. It does not crash the proxy.
* **OPA answers:** The policy is the object under `result` in OPA's answer. An answer with no `result` (OPA leaves it out when the decision is undefined) or with a `result` that is not an object holds no policy. The key is then denied every tool, as when OPA cannot be reached, answers with an error status or sends JSON that does not parse. This holds with `SHIELD_FAILURE_MODE=FAIL_OPEN` too. The audit event `rbac_fetch_failure` names the cause. The denial is kept for 5 seconds. The first call after that is still denied while the proxy asks OPA again, and later calls get the new answer. An empty object (`"result": {}`) is a policy with empty lists, and `MCP_EMPTY_ALLOWLIST_MODE` decides what it allows. To give keys without a rule a policy of their own, add a default to the Rego rule that `OPA_URL` points at, for example `default policy := {"allowed_tools": [], "blocked_tools": ["delete_all"]}`.
* **OPA answers with other keys:** The proxy reads these keys of `result`: `allowed_tools`, `blocked_tools`, `allowed_resources`, `egress_mode`, `allowed_domains`, `additional_denied_cidrs` and `role_name`. When `result` holds keys but none of these, for example a misspelled `allow_tools` or `{"allow": true}`, it is not a policy and the key is denied every tool, as above. When it holds at least one of them, it is a policy and the other keys are ignored, so a misspelled key beside a correct one is not reported. A `null` in `allowed_tools` or `blocked_tools` denies every tool. A `null` in one of the other keys counts as no key.
* **Policies stored in Vault or Redis:** The same rule holds for the `policy` object in Vault (`secret/data/shield/tenant/<key>`) and for the JSON object in Redis (`shield:rbac:<key>`): when it holds keys but none that the proxy reads, the key is denied every tool and an `rbac_fetch_failure` audit event names the cause. An empty object (`{}`) is still a policy with empty lists. A key with no `shield:rbac:<key>` in Redis gets the tool rules of its role in `policies.yaml`, or empty lists when there is no role. This holds for an entry that was deleted, evicted or flushed too, so deleting it does not take the tools away. To take a key away entirely, remove it from `VALID_VIRTUAL_KEYS` (with `OVERRIDE_CLIENT_AUTH=true`, its caller is then served as `anonymous`). To keep the key and refuse every tool, store `{"allowed_tools": ["none"]}`, a list with one name that no tool has. It refuses every tool in both modes of `MCP_EMPTY_ALLOWLIST_MODE`. `{}` and `{"allowed_tools": []}` do so under `DENY_ALL` only: under `BLOCKLIST_ONLY` they allow every tool. A policy returned by [your own resolver](/docs/guides/mcp-tool-governance#a-resolver-of-your-own) is a role and may hold settings only.
* **Start-up check:** At start the proxy asks OPA for the policy of a probe key, `__mcp_startup_probe__`, and logs a line when that policy has no `allowed_tools` (`CRITICAL` with `BLOCKLIST_ONLY`, `WARNING` with `DENY_ALL`). When OPA gives no policy for the probe key, that line is not logged. An `rbac_fetch_failure` audit event that names the cause is written instead. When the policies file has tool rules, one more warning says that they are not applied, because OPA or Vault answers for every key.
* **Without OPA and Vault:** The start-up lines describe the roles in the policies file: how many of the roles in use (by a key or as `default_role`) have no `allowed_tools`, or a tool list that cannot be read. No line is logged when every role in use lists its tools. Under `DENY_ALL` there is also none when `UPSTREAM_MCP_BASE_URL` is not set and no role has a tool rule; the `MCP:` line of the start-up summary then says that a call that names its own server is refused. When some configured keys have a policy in Redis, one more warning counts the keys that have none and whose role has `allowed_tools`: these get their role's tools from the file.

## FAQ

**Q: Will users notice a delay if the OPA server is down?**
A: If the policy is already cached, users will not notice a delay; the proxy will serve the stale policy while the background task retries and fails silently. If the policy is *not* cached, the request will hang until the network timeout is reached and then fail closed (deny access).

**Q: Are Vault tokens or OPA responses logged to the console?**
A: No. The resolver is designed not to log raw tokens or full policy responses.

## Practical Effect
This caching strategy decouples external authorization latency from LLM request latency. Policies are kept fresh in the background, ensuring high performance without sacrificing governance, though it accepts a narrow window of eventual consistency during policy revocation.

## Related Tests
Tests: [`tests/test_security_hardening.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_security_hardening.py).
