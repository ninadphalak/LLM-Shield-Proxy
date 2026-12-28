# Pluggable Tool-Call RBAC (MCP Governance)

[⬅️ Back to Features Catalog](/docs/features-overview)

## What it does

This feature checks MCP tool calls sent to `/v1/mcp` against the role resolved for the request. A denied
call returns an error before the proxy contacts the tool server.

The tool rules apply on `/v1/mcp` only. On the provider routes, such as `/v1/chat/completions`, the
proxy does not check the tool calls in a model's reply against the policy. They reach the client,
streamed or not, whatever the role allows.

## How it works

1. **Tool call:** The agent sends a `tools/call` request to `/v1/mcp`. The proxy reads the tool name from it.
2. **Policy Resolution:** The tool name is checked against the policy from the configured source: the policies file, a Redis policy, HashiCorp Vault, or Open Policy Agent (OPA). See [which source answers](/docs/pluggable-rbac-engine#which-source-answers).
3. **Denial path:** If the resolved policy does not allow the requested tool, the supported path returns the documented denial response before forwarding that tool call. Parser, resolver, and transport failure modes require separate tests.


```mermaid
flowchart TD
    A[Agent calls 'exec_sql' on /v1/mcp] --> B(Read the tool name)
    B --> C(Policy resolver)
    C -->|Authorized| D[Forward to MCP Server]
    C -->|Unauthorized| E[Reject Tool Execution]
```


View diagram on GitHub mobile 📱 -->


## Performance Profile
- **Performance:** Workload and environment dependent; measure this path under the published benchmark protocol.
- **Overhead:** Includes parsing and policy resolution. Measure it with the resolver and traffic
  pattern used in production.

## Configuration Flags

| Environment Variable / File | Description | Linked Deployment Guide |
| :--- | :--- | :--- |
| `policies.yaml` | Define `allowed_tools: ["fetch_data", "read_file"]` per security role. | [View in POLICIES.md](/docs/policies) |
| `UPSTREAM_MCP_BASE_URL` | The tool server that allowed calls on `/v1/mcp` go to. | [View in the governance guide](/docs/guides/mcp-tool-governance) |

## Critical Logic & Edge Cases
* **Allowlist behavior:** With a non-empty `allowed_tools` policy on the documented resolver/path, an unlisted tool is denied. An empty allowlist denies every tool by default. `MCP_EMPTY_ALLOWLIST_MODE=BLOCKLIST_ONLY` is the explicit allow-all-except-blocked mode and emits a critical startup warning; verify resolver configuration at startup.
* **Denial response:** A rejected call returns a JSON-RPC permission error instead of contacting
  the tool server. The calling agent decides whether and how to recover.

## FAQ

**Q: Can I integrate this with Open Policy Agent (OPA)?**
A: Yes. Set `OPA_URL`. See [OPA and Vault resolvers](/docs/features/ultra-low-latency-streaming-traffic-engineering/opa-vault-rbac-resolvers). For another policy source, `BasePolicyResolver` is an extension point.

**Q: Does this secure Model Context Protocol (MCP) servers?**
A: The gateway can enforce configured tool and egress policies on MCP traffic sent to `/v1/mcp`. It does not prevent prompt injection, detector misses, stolen credentials, direct/bypass connections, or an allowed tool from returning sensitive data; combine it with network and application controls.


## Related Tests
Tests: [`tests/test_tool_rbac_and_compliance.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_tool_rbac_and_compliance.py).
