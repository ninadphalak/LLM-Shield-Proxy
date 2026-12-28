# JSON Bomb / Payload Nesting Depth Protection

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **JSON Depth Limit** protects the proxy from deeply nested JSON payloads ("JSON bombs"). By strictly capping recursive traversal depth, it reduces the risk of stack overflow and CPU exhaustion attacks. Note that this feature specifically limits *nesting depth*-it does not limit total payload size, string length, or concurrency.

## How It Works
The proxy inspects JSON payloads to locate strings that require redaction (e.g., within `messages` arrays or `tool_calls`). 

1. **Depth Tracking:** After Python's `json` module has parsed the payload, the proxy tracks the recursive depth of the Abstract Syntax Tree (AST).
2. **Hard-Capped Traversal:** The engine enforces a strict recursive depth limit. It depends on the kind of request, see [the limits](#configuration-flags).
3. **Bounded Rejection:** If the parser detects nesting that exceeds this limit, traversal halts immediately and the proxy returns an HTTP `400 Bad Request`.

```mermaid
flowchart TD
    A[Inbound JSON Payload] --> B(AST Depth Tracker)
    B --> C{Deeper than the limit?}
    C -->|Yes| D[Drop Socket & Return HTTP 400]
    C -->|No| E[Continue Redaction Traversal]
```

## Performance Profile
- **Performance:** Evaluation overhead is highly dependent on the workload. Measure this path under your specific benchmark protocol.
- **Overhead:** The proxy must parse and traverse enough of the payload to enforce the limit. While this check mitigates deep-recursion risks, it does not guarantee absolute service stability against all DoS vectors.

## Configuration Flags

| Request | Limit |
| :--- | :--- |
| Ordinary requests, such as `/v1/chat/completions` and `/v1/messages` | 20 levels. Fixed: no setting changes it. The levels are counted from the body or from a part of it, such as a tool schema. |
| MCP requests on `/v1/mcp` | 20 levels. Fixed: no setting changes it. |
| JSON-RPC 2.0 bodies sent to a provider route | `AST_MAX_DEPTH` levels (default: 40). `AST_BRACKET_MULTIPLIER` (default: 10) also bounds the total number of brackets, to `AST_MAX_DEPTH` times that number. |

## Implementation Details & Edge Cases
* **Legitimate Nesting:** Complex agentic workflows (like MCP tool arguments) can produce deeply nested schemas. Always test the depth limit against your specific clients and models; 20 levels are enough for most, but may not accommodate all valid use cases.
* **Rejection Point:** If a payload exceeds the limit, the proxy returns a 400 error *before* forwarding the request upstream. On `/v1/mcp` it returns a JSON-RPC error instead. However, remember that the underlying ASGI server and middleware have already consumed some resources to receive the payload.

## FAQ

**Q: Have legitimate LangChain or MCP payloads hit the depth limit?**
A: It is possible depending on how deeply the client nests tool schemas. We strongly recommend measuring the maximum depth of your production payloads. The limit of 20 for ordinary and MCP requests cannot be raised, so a deeper tool schema has to be made flatter. `AST_MAX_DEPTH` changes the limit only for JSON-RPC 2.0 bodies sent to a provider route.

**Q: Does this feature also block massive strings (e.g., megabytes of text)?**
A: No. Depth protection strictly addresses JSON nesting. You must implement separate limits for body size, connection timeouts, and concurrency to fully protect the gateway.

**Q: Does this reject malicious payloads before authentication?**
A: No. On the standard HTTP path, authentication evaluates *before* JSON body parsing begins. The infrastructure still performs work to establish the connection and authenticate the request.

## Practical Effect
This protection acts as a safeguard against malicious or poorly formed JSON that aims to crash the parser via recursive stack exhaustion. For comprehensive protection, operators must combine this with standard WAF policies like body-size and line-size limits.

## Related Tests
Tests: [`tests/test_security_hardening.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_security_hardening.py).
