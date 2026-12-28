# Graceful Shutdown / Pod Drain

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **Graceful Shutdown** feature allows active Server-Sent Events (SSE) streams a configured window of time to finish during an orderly process termination (e.g., a Kubernetes scale-down or deployment rollout). 

## How It Works
When Kubernetes stops a pod, it sends a `SIGTERM` signal. The `llm-shield-proxy` command handles it like this:

1. **Not ready at once:** the listening socket is closed, so no new connection is accepted, and `/readyz` answers `503` (`"status": "draining"`) on any connection still open.
2. **Drain window:** requests and streams already in progress continue.
3. **Stop before the deadline:** 2 seconds before `DRAIN_TIMEOUT_SECONDS` ends, the proxy stops what is still open. A stream ends with one error event (code `proxy_shutting_down`) and then `data: [DONE]` (or an `event: error` frame on `/v1/messages`). Text already restored is sent first. A request still waiting for a non-streamed reply gets `HTTP 503` with `Retry-After: 1`.
4. **Exit:** at `DRAIN_TIMEOUT_SECONDS` anything left is cancelled, the HTTP connection pools, Vault clients and keys are closed, and the process exits.

Starting the app with `uvicorn` directly still runs steps 1 to 3, because the app itself watches for the signal. Only the hard limit in step 4 comes from the `llm-shield-proxy` command, which passes `DRAIN_TIMEOUT_SECONDS` to uvicorn as `--timeout-graceful-shutdown`. With plain `uvicorn`, pass that option yourself; without it, uvicorn waits for every open connection to close, with no limit. Uvicorn releases older than 0.24 have no such option; with them the command also waits without a limit.

```mermaid
flowchart TD
    A[K8s SIGTERM] --> B(Set /health to False)
    B --> C[Stop Accepting New Sockets]
    C --> D{Active Streams > 0?}
    D -->|Yes| E[Wait for Streams to Finish]
    E -.-> D
    D -->|No| F[Close Pools & Terminate]
```

## Performance Profile
- **Overhead:** Tracking active connections introduces minimal, environment-dependent overhead on the critical path.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `DRAIN_TIMEOUT_SECONDS` | Longest the process waits for open requests and streams after `SIGTERM` (default 25 s). Open streams are ended with an error event 2 seconds before it. `0` waits without a limit, as 1.8.0 did. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Kubernetes Orchestration:** You must configure the Kubernetes `terminationGracePeriodSeconds` to be *longer* than `DRAIN_TIMEOUT_SECONDS` (e.g., 30s grace period for a 25s drain timeout). Otherwise, Kubernetes will forcefully kill the pod with `SIGKILL` before the proxy can finish draining.
* **Docker and Compose:** With Docker, use `docker stop -t 30`, or `stop_grace_period: 30s` in Compose. Docker's own limit is 10 seconds, which is shorter than the default drain time of 25 seconds.
* **HTTP/2 Connection Pooling:** The shared `httpx.AsyncClient` pool is closed in its entirety after the drain wait expires. The proxy does not selectively close idle sockets upon receiving the signal.

## FAQ

**Q: Will users notice when a pod is draining?**
A: Existing streams may finish until 2 seconds before `DRAIN_TIMEOUT_SECONDS`. A stream still open then ends with an error event the client can read, so the client can retry against another pod.

**Q: Why does the proxy return a `429 Too Many Requests` when draining?**
A: While draining, any new requests that slip past the ingress controller before routing tables converge are immediately rejected with a `429`. This allows upstream gateways to safely retry the request against a healthy pod.

## Practical Effect
This feature prevents abrupt disconnection of active LLM streams during routine deployments and autoscaling events, provided the streams complete within the configured timeout window.

## Related Tests
Tests: [`tests/test_enterprise_resiliency.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_enterprise_resiliency.py), [`tests/test_process_lifecycle.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_process_lifecycle.py).
