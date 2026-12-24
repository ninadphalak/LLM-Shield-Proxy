# Pluggable Tool-Call RBAC (MCP Governance)

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **Pluggable Tool-Call RBAC (MCP Governance)** feature enforces access control on Model Context Protocol (MCP) tool execution. It evaluates incoming tool call requests on the `/v1/mcp` route against a configured policy resolver (the policies file, Redis, OPA, or Vault) to determine if the specific tenant is authorized to use the requested tool.

## How It Works
The proxy intercepts tool execution payloads before they reach the downstream MCP server.

1. **Policy source:** The caller's role in `policies.yaml` supplies the tool rules, unless OPA, Vault or the key's own policy in Redis does. See [which source answers](/docs/pluggable-rbac-engine#which-source-answers).
2. **Execution:** When a request hits `/v1/mcp`, the proxy queries the resolver to see if the caller's Virtual Key is authorized to execute the requested tool name.
3. **Completion:** If authorized, the payload is forwarded. If denied, the proxy rejects the request immediately.

```mermaid
graph LR
    A[Input Stream] --> B(Pluggable Tool-Call RBAC)
    B --> C[Sanitized Output / Egress]
```

## Performance Profile
- **Overhead:** Latency depends heavily on the chosen resolver. Memory and Redis resolvers are fast, while network-bound OPA/Vault resolvers rely on caching to maintain throughput.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `OPA_URL` | Selects the OPA resolver if configured. | [View in deployment.md](/docs/deployment) |
| `REDIS_URL` | Reads the key's own policy from `shield:rbac:<key>`. A key without one gets its role in `policies.yaml`. | [View in deployment.md](/docs/deployment) |
| `MCP_EMPTY_ALLOWLIST_MODE` | Defaults to `DENY_ALL`. If set to `BLOCKLIST_ONLY`, any tool not explicitly blocked is allowed. | [View in deployment.md](/docs/deployment) |
| `UPSTREAM_MCP_BASE_URL` | Selects the upstream target for the scoped MCP gateway. | [View in the governance guide](/docs/guides/mcp-tool-governance) |

## Implementation Details & Edge Cases
* **Empty-Policy Default:** If a tenant has no policy defined, the default behavior is `DENY_ALL` (all tool calls are blocked). If you deploy in `BLOCKLIST_ONLY` mode, the proxy will emit a critical warning at startup because an empty policy will implicitly allow everything.
* **Startup Probe:** The application tests the policy resolver at startup using a sentinel request to verify connectivity and configuration. When the policies file supplies the tool rules, the start-up lines count the roles in use whose `allowed_tools` is empty or whose tool lists cannot be read. An empty policy under `DENY_ALL` is reported only when `UPSTREAM_MCP_BASE_URL` is set or a role has a tool rule.

## FAQ

**Q: Is `/v1/mcp` a complete MCP Server implementation?**
A: No. It acts as a specialized proxy route that supports a documented JSON-RPC subset for tool execution. A standard MCP client can connect to it. It keeps no session, opens no event stream to the client, and does not serve every MCP method. See [what a client can use](/docs/guides/mcp-tool-governance#what-a-client-can-use).

**Q: Where can I see the audit logs for this feature?**
A: Access decisions emit audit metadata. Delivery depends on your configured audit transport.

## Practical Effect
This feature acts as a strict policy checkpoint, ensuring agents can only execute tools they are explicitly authorized to use via the defined RBAC resolver.

## Related Tests
Tests: [`tests/test_proxy.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_proxy.py).
