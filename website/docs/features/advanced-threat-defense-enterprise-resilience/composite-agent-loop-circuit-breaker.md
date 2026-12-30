# Agent Loop Circuit Breaker

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **Circuit Breaker** tracks autonomous agent tool calls to detect when an agent is stuck in a hallucination loop (e.g., repeatedly submitting the exact same failed SQL query). When a loop is detected, it severs the connection to stop the agent from burning through token budgets and tool capacity.

## How It Works
When given tools, autonomous agents will sometimes repeat failed actions indefinitely until they hit a hard limit.

1. **What is an agent step:** A request that carries a tool result, or tool calls in its last assistant turn.
2. **What is the same step:** This depends on the API shape. Other arguments or another body are a new step, so paging through results is not a loop.
   - **OpenAI Chat Completions and Ollama chat (`tool_calls`):** The last tool calls (name and arguments) are the same as those of the session's previous request. A loop is detected also when the conversation grows with every step.
   - **Anthropic Messages, OpenAI Responses, Gemini and Bedrock Converse:** The whole body is byte for byte the same. **A loop whose conversation grows with every step is not detected in these shapes.** Most agents add each call and its result to the conversation, so do not rely on the breaker there.
3. **What is counted:** A step the provider answered successfully. The count goes up after the answer. Any other request of the session in between starts the count again.
4. **Circuit breaking:** With `AGENT_BREAKER_THRESHOLD=3`, a step that was answered twice in a row is refused the third time. The proxy answers HTTP `429 Too Many Requests` with the headers `X-Shield-Circuit-Breaker: TRIPPED`, `Retry-After: 60` and `X-Should-Retry: false`, and forwards nothing. The OpenAI and Anthropic SDKs read `X-Should-Retry: false` and raise the error to the agent at once. A client that does not know this header, waits 60 seconds and sends the step again is slowed down, not stopped.
5. **Opening again:** The step passes again 60 seconds after its first refusal, and the count starts from zero, so a full new run of steps passes before the next refusal. Asking again earlier does not push that time back. A different request of the session passes at once.

### What is never counted

- A retry after a provider error (429, 5xx), a timeout or a cut connection. An HTTP 200 reply that holds an `error` object, and a stream that ends in an error event or has no end marker, are not answers either.
- A plain chat turn sent again, for example "regenerate". It carries no tool result, and its last assistant turn has no tool calls. So a program that repeats one plain prompt after each successful answer is not stopped. Up to 1.12.x it was refused at the third send.
- An embeddings request, or any other request without tool calls and tool results.
- Identical calls in flight at the same time. Together they count as one step.
- A request the breaker itself refused.

The refusal looks like this:

```json
{"error": "circuit_breaker_tripped", "reason": "agent_loop_detected", "consecutive_turns": 3}
```

### What is kept

For each virtual key and `X-Session-ID`, the proxy keeps one record: a keyed digest of the current step, a random token and the count. With `REDIS_URL` set the record is in Redis and all replicas share it. Otherwise each worker process keeps and counts its own, so with several workers a loop can take more steps to reach the threshold. The record expires 10 minutes after it was last saved. A process keeps at most 10,000 of them.

The request scan runs first, and the breaker gets only the digest from it, made from the body as the client sent it, before any value is replaced. So the comparison is the same in every masking mode, including `SCRUB` (every value becomes the same token) and `STATELESS_CRYPTO` (every token is different). An agent that calls one tool for a different customer on each turn is not refused. A step the breaker refuses has been scanned first, so a looping agent costs one scan per refused step.

The breaker never keeps request text. The digests are HMAC-SHA256 under a secret: derived from `SHIELD_ENCRYPTION_KEY` when it is set, else from the first key of `STORED_VALUES_ENCRYPTION_KEYS` (while that key is being changed, replicas with different first keys count a loop separately), otherwise a random key that the replicas sharing one Redis create there once. The session id is stored only as a digest. Two virtual keys that send the same session id have separate state.

```mermaid
flowchart TD
    A[Agent Calls 'fetch_data'] --> B(Proxy Tracker)
    B --> C{Same step already answered twice in a row?}
    C -->|No| D[Forward to Upstream]
    D -->|Successful answer| F[Count the step]
    C -->|Yes| E[HTTP 429, nothing forwarded]
```

## Performance Profile
- **Storage:** One small record per session whose last request was an agent step: a 64-character digest, a token and a count. With Redis, a plain request that carries `X-Session-ID` costs one delete. An agent step costs one read before it is forwarded and one read and one write after its answer, and a new step one more write.
- **CPU:** For an agent step, one HMAC over its tool calls or its body, off the event loop.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ENABLE_AGENT_BREAKER` | Turns the breaker on (default `true`). With `false` the breaker keeps no state at all. Can be set per role in `policies.yaml`, for example `ENABLE_AGENT_BREAKER: false` on the role of an agent that polls on purpose. | [View in deployment.md](/docs/deployment) |
| `AGENT_BREAKER_THRESHOLD` | How many times in a row a step may be sent before it is refused (default 3: answered twice, refused the third time). A value below 2 works as 2. | [View in deployment.md](/docs/deployment) |
| `AGENT_BREAKER_ALLOW_CLIENT_BYPASS` | Honour the client header `X-Shield-Bypass-Breaker: true` (default `false`). Can be set per role in `policies.yaml`. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Payload Comparison:** Tool calls are compared as their exact name and arguments. Bodies are compared byte for byte. Semantically identical payloads with different JSON formatting or slight variations do not count as repeats. The tool results are not compared where the body has OpenAI `tool_calls`: the same call with a new result is the same step.
* **Intervention Limits:** The proxy simply returns a 429 error; it does not attempt to inject a synthetic system message to "coach" the agent out of the loop. It is up to the client application to handle the 429 appropriately.
* **Client bypass header:** Up to 1.7.3 any caller could switch the breaker off for its own request with `X-Shield-Bypass-Breaker: true`. Since 1.8.0 the header is ignored unless `AGENT_BREAKER_ALLOW_CLIENT_BYPASS` is on, globally or for the caller's role.
* **Changes in 1.8.0:** 1.7.3 compared only the first 4 KiB of each request with a similarity measure. A conversation whose first 4 KiB did not change, such as one with a long system prompt, answered 429 from its third turn. It also kept those 4 KiB of raw request text per session, in memory and in Redis. Neither happens now. Records 1.7.3 wrote to Redis (`circuit_breaker:<session id>`) are never read and expire within 10 minutes. To remove them sooner: `redis-cli --scan --pattern 'circuit_breaker:*' | xargs redis-cli del`.

* **Changes in 1.13.0:** Up to 1.12.x every identical request counted when it arrived, whatever the provider answered, and each refusal kept the state for another 10 minutes. The step passed again only after 10 minutes without a request. The refusal had no `X-Should-Retry` header. No setting brings that back. Records of earlier versions in Redis (`agent_breaker:v2:...`) are not read and expire within 10 minutes.

## FAQ

**Q: Will this break LangChain agents that intentionally call a tool multiple times?**
A: It depends. If the agent calls the same tool with *different* arguments (e.g., paginating through results), the circuit breaker will not trip. It only triggers on consecutive, identical steps that the provider answered. If your agent relies on identical idempotent polling, raise the threshold or set `ENABLE_AGENT_BREAKER: false` on that agent's role.

**Q: How does the proxy know which "session" an agent is in?**
A: Client applications must provide a consistent `X-Session-ID` header. The proxy uses this header, together with the caller's virtual key, to isolate loop tracking per agent trajectory.

## Practical Effect
The breaker limits what an agent that repeats one answered step can spend. It tells the agent with an error, and the client application decides what to do next. It is not a spending limit: use the [request limits](/docs/deployment) for that.

## Related Tests
Tests: [`tests/test_agent_breaker_counts_only_answered_steps.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_agent_breaker_counts_only_answered_steps.py), [`tests/test_circuit_breaker.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_circuit_breaker.py), [`tests/test_agent_breaker_keeps_no_request_text.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_agent_breaker_keeps_no_request_text.py).
