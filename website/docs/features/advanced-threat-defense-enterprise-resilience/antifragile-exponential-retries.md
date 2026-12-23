# Exponential Retries

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **Exponential Retries** feature retries the same provider after a temporary failure: a connection error, a connect timeout, or a provider `408` or `5xx` such as `502 Bad Gateway` or `503`. The wait grows between attempts so the provider is not flooded. Any other `4xx`, such as `404`, `409`, `415` or `422`, is not retried: the same request gets the same answer, so it goes back to the client at once.

A call that was sent and got no complete answer within `HTTP_TIMEOUT_SECONDS` is not retried either. A second try would wait as long again, and the provider may bill both. The client gets one timeout error (HTTP `503`). For reasoning models and other long answers, raise `HTTP_TIMEOUT_SECONDS` (default 120 seconds).

A provider rate limit (HTTP `429`, or `529` from Anthropic) is not retried by default. The proxy sends it back to the client once, with the provider's `retry-after`, `x-should-retry` and rate-limit headers, and the client's own backoff decides when to try again. A configured fallback provider is still tried first. `RETRY_ON_RATE_LIMIT=true` brings back retries on a rate limit.

## How It Works
1. **Backoff:** Before retry number n (counted from 0), the proxy waits `min(5, 0.5 * 2^n)` seconds times a random factor between 0.5 and 1. The first wait is at most 0.5 seconds, the second at most 1 second, and no wait is longer than 5 seconds.
2. **Jitter:** The random factor spreads retries from concurrent requests over time.
3. **Rate limits go back to the client.** A provider 429 or 529 is not retried by default. Most SDKs and coding agents retry on their own and read `retry-after`; a second retry loop in the proxy would multiply the requests the provider sees. With `RETRY_ON_RATE_LIMIT=true` the proxy retries a 429 or 529 up to `MAX_RETRIES` times. Each wait is then at least the provider's `retry-after-ms` or `retry-after`, and a `retry-after` over 60 seconds ends the retries: the client gets the reply.
4. **The provider's retry signal is followed on a 408 or 5xx.** `x-should-retry: false` stops the retries. A `retry-after-ms` or `retry-after` makes each wait at least that long, and a value over 10 seconds ends the retries: the client gets the reply with its headers, after a configured fallback provider is tried.
5. **A sent request that times out is not sent again.** The time limit counts from when the request starts to go out. Past it, a configured fallback provider is tried, and then the client gets the timeout error. A refused connection, a failed name lookup and a connect timeout are still retried, because nothing was sent. A connection that is lost before the time limit is retried as well: the provider closed or reset it, or another request on the same HTTP/2 connection timed out. The same rules apply to the calls to the fallback provider: it is called again after a 5xx of its own, but not after its own timeout. All of this holds until the reply starts to reach the client. A stream that has started and then stalls or breaks ends with an error event, with no retry and no fallback.

```mermaid
flowchart TD
    A[Initial Request] --> B(Provider)
    B -.->|502 or 503| C(Calculate Backoff)
    C -->|Wait up to 0.5s| D[Retry 1]
    D -.->|503 Unavailable| C
    C -->|Wait up to 1s| E[Retry 2]
    E -.->|200 OK| F[Reply to Client]
    B -.->|429 or 529| G{Fallback configured?}
    G -->|Yes| H[Try fallback]
    G -->|No| I[Reply to client with retry-after]
```

## Performance Profile
- **Latency Impact:** `asyncio.sleep()` does not block the event loop, so other requests continue processing normally. However, the retried request remains active in memory, consuming connection capacity and adding to total response latency.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `MAX_RETRIES` | The maximum number of retry attempts before returning the error to the client (default 3). | [View in deployment.md](/docs/deployment) |
| `HTTP_TIMEOUT_SECONDS` | How long one call may take (default 120). Raise it for reasoning models. A call that passes it is not retried. | [View in deployment.md](/docs/deployment) |
| `RETRY_ON_RATE_LIMIT` | Retry a provider 429 or 529 inside the proxy, honouring `retry-after` up to 60 seconds (default false). | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Non-Recoverable Errors:** A provider `4xx` other than `408`, `429` and `529` is never retried, because retrying it will not succeed. A `400`, `401` or `403` also skips the fallback provider; any other such `4xx` still tries a configured fallback.
* **Stateful Tool Calls:** Retrying a text generation request is usually safe. However, retrying a state-changing tool call (e.g., `execute_sql_insert`) can cause duplicate actions if the upstream provider lacks idempotency keys. Always test retries on state-changing paths.

## FAQ

**Q: Will the client application timeout while the proxy is retrying?**
A: Possibly, depending on your client's timeout configuration. If you set `MAX_RETRIES=5`, the total backoff sleep time could exceed 15 seconds. Client applications connecting to the proxy should configure their `read_timeout` to at least 30 seconds to allow the proxy enough time to recover the request.

**Q: Does this conflict with Provider Failover Routing?**
A: No. For other failures the proxy retries first, and only when `MAX_RETRIES` is used up does it try the secondary provider. A provider 429 or 529 is not retried by default, so it goes to the secondary provider at once when one is configured, and back to the client when none is. A call that timed out after it was sent does the same.

## Practical Effect
The proxy absorbs short provider outages and connection errors. It does not absorb rate limits by default: the client sees the 429 or 529 with the provider's retry headers and backs off on its own. Clients that cannot retry need `RETRY_ON_RATE_LIMIT=true`.

## Related Tests
Tests: [`tests/test_antifragile_dispatcher.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_antifragile_dispatcher.py).
