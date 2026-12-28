# Provider Failover with Per-Request Override

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
This feature extends the global provider failover routing by allowing client applications to explicitly dictate the fallback destination on a per-request basis. This provides a secondary route for failed requests, though it does not guarantee equivalent model behavior or successful completion.

## How It Works
A configured fallback gives eligible failed requests a second chance to succeed:

1. **Global Fallback:** For a connection error, a timeout or an error status other than `400`, `401` and `403`, the proxy can replay the request to a globally defined `FALLBACK_BASE_URL`.
2. **Fallback Credentials:** The failover path automatically uses the configured `FALLBACK_API_KEY` for authentication.
3. **Per-Request Override:** With `ALLOW_CLIENT_UPSTREAM_OVERRIDE` on, a client can pass the `X-Shield-Fallback-URL` HTTP header. If the primary provider fails, the proxy will route the fallback request to the URL specified in this header rather than the global default.

```mermaid
flowchart TD
    A[Client Request] --> B(Primary OpenAI Endpoint)
    B -.->|HTTP 502 Bad Gateway| C(Check Fallback)
    C -->|Header Present| D[Route to X-Shield-Fallback-URL]
    C -->|Global Config| E[Route to Default Mirror]
```

## Performance Profile
- **Overhead:** Retries and failovers keep the request active on the event loop, adding latency and connection overhead.

## Configuration Flags

| Environment Variable / Header | Description | Linked Guide |
| :--- | :--- | :--- |
| `FALLBACK_BASE_URL` | Global fallback URL if the primary fails. | [View in deployment.md](/docs/deployment) |
| `FALLBACK_API_KEY` | Secondary API key for the global fallback provider. | [View in deployment.md](/docs/deployment) |
| `X-Shield-Fallback-URL` | Client HTTP header to dynamically override the fallback destination. | [View in POLICIES.md](/docs/policies) |

## Implementation Details & Edge Cases
* **Target Approval:** The header is ignored unless `ALLOW_CLIENT_UPSTREAM_OVERRIDE` is on. The proxy then checks that the host has a public address, and that it may receive the key the request carries. `allowed_domains` in a role applies to `/v1/mcp`, not to this header.
* **Air-gapped mode:** With `AIR_GAPPED_MODE` on, a request that could use `X-Shield-Fallback-URL` is refused with `HTTP 403`, and `FALLBACK_BASE_URL` is used only when it is on the egress gateway. See [Internal Egress Gateway Mode](/docs/features/air-gapped-egress).
* **Replay Risk:** LLM requests are not perfectly idempotent. A failed attempt might have reached the provider and consumed quota before timing out.

## FAQ

**Q: Can I use this to failover from OpenAI to Anthropic?**
A: Only when the fallback takes the same API format. A failover sends the body made for the first provider again, to the path that the client called, and does not convert it for the fallback. A request in the OpenAI format reaches an Anthropic fallback in the OpenAI format. A request that was [converted for Anthropic](./anthropic-adapter-implementation.md) reaches an OpenAI fallback in the Anthropic format. Choose a fallback that takes the format and the model names of the first provider.

**Q: Does the client have to wait a long time during a failover?**
A: Yes, failover adds the primary request's timeout to the secondary request's latency. You must tune timeouts to balance fast failures against false positives.

## Practical Effect
This feature allows client-side orchestration of resilience by giving applications the final say on where traffic should go if the primary provider fails. It does not magically fix failing queries or guarantee uptime.

## Related Tests
Tests: [`tests/test_enterprise_resiliency.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_enterprise_resiliency.py).
