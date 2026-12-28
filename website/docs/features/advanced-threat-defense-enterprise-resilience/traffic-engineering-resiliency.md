# Traffic Controls and Resilience

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
This feature combines token-bucket rate limits and timeout disciplines to manage system load and mitigate overload conditions. Rate limits are off by default: set `ENABLE_RATE_LIMITING=true`. It aims to protect the proxy from traffic spikes, though it does not guarantee universal availability.

## How It Works
The proxy counts requests per virtual key and rejects those over the limit. It does not measure its own load and does not shed requests because of it.

1. **Token-Bucket Rate Limiting:** With `REDIS_URL` set, the proxy executes an atomic Lua script (`evalsha`) in Redis for incoming requests. Without it, each process keeps its own buckets in memory. It enforces a Requests Per Minute (RPM) limit based on the client's Virtual Key.
2. **Timeout Disciplines:** The shared HTTP client enforces connect, read, write, and pool timeouts to prevent hung sockets from exhausting connection pools.

```mermaid
flowchart TD
    A[Traffic Spike] --> B(Token Bucket of the Virtual Key)
    B -->|Over the limit| C[HTTP 429 Too Many Requests]
    B -->|Under the limit| D[Process Request]
```

## Performance Profile
- **Overhead:** Rejected requests bypass the JSON lexer and PII redaction cascade entirely. However, the rate-limit checks (Redis network calls) and middleware execution still consume minor resources before rejection.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ENABLE_RATE_LIMITING` | Turns the rate limits on (default `false`). | [View in deployment.md](/docs/deployment) |
| `RATE_LIMIT_RPM` | Requests per minute per virtual key (default 6000 when enabled). | [View in deployment.md](/docs/deployment) |
| `RATE_LIMIT_BURST` | Token-bucket burst capacity (default 200 when enabled). | [View in deployment.md](/docs/deployment) |
| `GUARD_STREAM_RATE_LIMIT_RPM`, `GUARD_STREAM_RATE_LIMIT_BURST` | Separate bucket for `/v1/guard/rehydrate/stream` calls (one per streamed chunk). Unset: ten times the two settings above. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Burst Allowances:** The token-bucket allows for short bursts up to the configured capacity. Actual admission behavior depends on refill rates and Redis availability.
* **Upstream Timeout Segregation:** Connect and read timeouts are tuned independently. TCP/TLS handshakes are not instantaneous, so select timeout values based on measured network behavior.

## FAQ

**Q: Can I set different rate limits for different departments?**
A: Yes. Using `policies.yaml`, you can assign specific limits to specific roles (e.g., `RATE_LIMIT_RPM: 10000` for `role_data_science`, and `RATE_LIMIT_RPM: 100` for `role_interns`). Write the name in capital letters: the proxy does not start with `rate_limit_rpm`. The limits apply only when `ENABLE_RATE_LIMITING` is on.

**Q: What happens if Redis goes down? Do all requests get rate-limited?**
A: The rate limits still apply, but each process counts on its own. If Redis is unavailable, the proxy logs a warning and uses a bucket in its own memory with the same limits. With several processes or replicas, one key can then send more in total than the shared limit allows. No setting changes this.

## Practical Effect
The proxy uses a token bucket to throttle excessive requests per virtual key, returning an HTTP 429. Together with the timeouts, this reduces the risk of overload, though it cannot guarantee perfect availability.

## Related Tests
Tests: [`tests/test_enterprise_resiliency.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_enterprise_resiliency.py).
