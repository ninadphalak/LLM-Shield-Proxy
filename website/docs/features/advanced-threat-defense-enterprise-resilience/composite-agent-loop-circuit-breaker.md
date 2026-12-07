# Agent Loop Circuit Breaker

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **Circuit Breaker** tracks autonomous agent tool calls to detect when an agent is stuck in a hallucination loop (e.g., repeatedly submitting the exact same failed SQL query). When a loop is detected, it severs the connection to stop the agent from burning through token budgets and tool capacity.

## How It Works
When given tools, autonomous agents will sometimes repeat failed actions indefinitely until they hit a hard limit.

1. **Per-session tracking:** For each virtual key and `X-Session-ID`, the proxy keeps three things: a keyed digest of the tool calls in the request's last assistant turn, a keyed digest of the whole request body, and how many requests in a row repeated the one before. With `REDIS_URL` set they are kept in Redis for 10 minutes; otherwise in process memory.
2. **Loop Detection:** A request is a repeat when its last tool calls are the same as the session's previous tool calls, or when its body is byte for byte the same as the previous body. A body that differs anywhere, digits included, is a new step, so paging through results is not a loop.
3. **Circuit Breaking:** When a session has sent the same step `AGENT_BREAKER_THRESHOLD` times in a row, the proxy answers HTTP `429 Too Many Requests` with the header `X-Shield-Circuit-Breaker: TRIPPED` and forwards nothing.

Since 1.9.0 the request scan runs first, and the breaker gets only two keyed digests from it: one of the last tool calls and one of the whole body, both made from the body as the client sent it, before any value is replaced. So the comparison is the same as in 1.8.0 in every masking mode, including `SCRUB` (every value becomes the same token) and `STATELESS_CRYPTO` (every token is different). An agent that calls one tool for a different customer on each turn is not refused. A step the breaker refuses has been scanned first, so a looping agent costs one scan per refused step.

The breaker never keeps request text. The digests are HMAC-SHA256 under a secret: derived from `SHIELD_ENCRYPTION_KEY` when it is set, otherwise a random key that the replicas sharing one Redis create there once. The session id is stored only as a digest. Two virtual keys that send the same session id have separate state.

```mermaid
flowchart TD
    A[Agent Calls 'fetch_data'] --> B(Proxy Tracker)
    B --> C{Same step 3 times in a row?}
    C -->|No| D[Forward to Upstream]
    C -->|Yes| E[HTTP 429, nothing forwarded]
```

## Performance Profile
- **Storage:** One small record per active session: two 64-character digests and a count. With Redis, one read and one write per request that carries `X-Session-ID`.
- **CPU:** One HMAC over the request body per request, off the event loop.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ENABLE_AGENT_BREAKER` | Turns the breaker on (default `true`). With `false` the breaker keeps no state at all. Can be set per role in `policies.yaml`, for example `ENABLE_AGENT_BREAKER: false` on the role of an agent that polls on purpose. | [View in deployment.md](/docs/deployment) |
| `AGENT_BREAKER_THRESHOLD` | Consecutive repeats that trip the breaker (default 3). | [View in deployment.md](/docs/deployment) |
| `AGENT_BREAKER_ALLOW_CLIENT_BYPASS` | Honour the client header `X-Shield-Bypass-Breaker: true` (default `false`). Can be set per role in `policies.yaml`. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Payload Comparison:** Tool calls are compared as their exact name and arguments. Bodies are compared byte for byte. Semantically identical payloads with different JSON formatting or slight variations do not count as repeats.
* **Intervention Limits:** The proxy simply returns a 429 error; it does not attempt to inject a synthetic system message to "coach" the agent out of the loop. It is up to the client application to handle the 429 appropriately.
* **Client bypass header:** Up to 1.7.3 any caller could switch the breaker off for its own request with `X-Shield-Bypass-Breaker: true`. Since 1.8.0 the header is ignored unless `AGENT_BREAKER_ALLOW_CLIENT_BYPASS` is on, globally or for the caller's role.
* **Changes in 1.8.0:** 1.7.3 compared only the first 4 KiB of each request with a similarity measure. A conversation whose first 4 KiB did not change, such as one with a long system prompt, answered 429 from its third turn. It also kept those 4 KiB of raw request text per session, in memory and in Redis. Neither happens now. Records 1.7.3 wrote to Redis (`circuit_breaker:<session id>`) are never read and expire within 10 minutes. To remove them sooner: `redis-cli --scan --pattern 'circuit_breaker:*' | xargs redis-cli del`.

## FAQ

**Q: Will this break LangChain agents that intentionally call a tool multiple times?**
A: It depends. If the agent calls the same tool with *different* arguments (e.g., paginating through results), the circuit breaker will not trip. It only triggers on consecutive, identical steps. If your agent relies on identical idempotent polling, raise the threshold or set `ENABLE_AGENT_BREAKER: false` on that agent's role.

**Q: How does the proxy know which "session" an agent is in?**
A: Client applications must provide a consistent `X-Session-ID` header. The proxy uses this header, together with the caller's virtual key, to isolate loop tracking per agent trajectory.

## Practical Effect
This feature acts as a financial and operational safeguard, terminating runaway agents before they consume excessive tokens or overload internal APIs with identical, useless requests.

## Related Tests
Tests: [`tests/test_circuit_breaker.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_circuit_breaker.py), [`tests/test_agent_breaker_keeps_no_request_text.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_agent_breaker_keeps_no_request_text.py).
