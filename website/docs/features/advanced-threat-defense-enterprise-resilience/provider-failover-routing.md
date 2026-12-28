# Provider Failover Routing

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
**Provider Failover Routing** attempts to recover from primary provider outages by routing the request to a pre-authorized secondary endpoint. It provides a fallback path for specific transient or infrastructure errors but does not guarantee zero downtime or identical model behavior.

## How It Works
If a primary provider fails, the proxy intercepts specific error codes and retries the request against a configured secondary endpoint.

1. **Error Interception:** The proxy's `httpx` client monitors outbound connections. A connection error, a timeout, or an error status other than `400`, `401` and `403` counts as a failure. A connection error, a `408` and a `5xx` other than `529` are first [retried](antifragile-exponential-retries.md) on the primary provider. A rate limit (`429` or `529`) goes to the fallback provider at once by default, and so does any other `4xx`, such as `404`. A connect timeout is first retried on the primary provider. A call that was sent and passed `HTTP_TIMEOUT_SECONDS` is not: it goes to the fallback provider at once.
2. **Key-Swapping & Rerouting:** For an eligible failure, the proxy selects the configured fallback API key and base URL, then attempts to send the payload to the fallback provider.
3. **Client-Visible Result:** If the fallback succeeds, the response is streamed back to the client as normal. The proxy surfaces the failover event in its telemetry.

```mermaid
flowchart LR
    A[Proxy] -->|HTTP Request| B(Primary Provider)
    B -.->|Timeout / 503 / 429| A
    A -->|Swap Key & Reroute| C(Fallback Provider)
    C -.->|HTTP 200 OK| A
    A --> D[Client Application]
```

## Performance Profile
- **Overhead:** A failover event intrinsically adds request latency, requires additional connection overhead, and consumes usage quota on the secondary provider.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `FALLBACK_BASE_URL` | The URL of the secondary provider. | [View in deployment.md](/docs/deployment) |
| `FALLBACK_API_KEY` | The API key for the secondary provider. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Model Name Preservation:** The failover routing path sends the originally requested model name to the fallback provider. Operators must verify that the model name exists on the secondary provider and behaves as intended.
* **Air-gapped mode:** With `AIR_GAPPED_MODE` on, failover happens only to a `FALLBACK_BASE_URL` on the egress gateway. See [Internal Egress Gateway Mode](/docs/features/air-gapped-egress).
* **Errors Excluded:** `400 Bad Request`, `401 Unauthorized` and `403 Forbidden` do not trigger a failover. Any other error status does, `404` and `429` included. Automatically replaying an invalid or unauthorized request could duplicate side effects or obscure the root cause.

## FAQ

**Q: Can I use this to failover between different providers, like OpenAI to Anthropic?**
A: Only when the fallback takes the same API format. A failover sends the body made for the first provider again, to the path that the client called, and does not convert it for the fallback. A request in the OpenAI format reaches an Anthropic fallback in the OpenAI format. A request that was [converted for Anthropic](../ultra-low-latency-streaming-traffic-engineering/anthropic-adapter-implementation.md) reaches an OpenAI fallback in the Anthropic format. Choose a fallback that takes the format and the model names of the first provider.

**Q: How do I test that this works in production?**
A: In a non-production environment, route the primary path to a deliberately failing endpoint and verify that the configured failure class triggers the fallback.

## Practical Effect
For specific infrastructure failures, the proxy can seamlessly attempt a secondary endpoint. This adds resilience, but the retry adds latency and the fallback model may behave differently than the primary.

## Related Tests
Tests: [`tests/test_enterprise_resiliency.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_enterprise_resiliency.py).
