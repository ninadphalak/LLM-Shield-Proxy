# Service Mesh Native gRPC ext_proc Integration

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **gRPC `ext_proc` integration** allows an Envoy proxy (like those used in Istio) to send HTTP request and response bodies directly to the LLM-Shield-Proxy over gRPC for processing, bypassing the standard HTTP reverse proxy path. 

## How It Works
Instead of routing traffic out of the service mesh to the proxy via standard HTTP (which adds TCP handshakes and networking latency), Envoy delegates the payload inspection directly.

1. **Envoy Delegation:** Envoy is configured with an `ext_proc` filter. It sends HTTP body messages to the proxy over a gRPC connection (often via a local Unix Domain Socket).
2. **Buffer Mutation:** The proxy receives the raw HTTP buffers, applies the PII masking cascades, and streams the mutated buffers back to Envoy.
3. **Envoy Forwarding:** Envoy forwards the mutated payload to the upstream LLM. 

## Setting it up safely

- **Set `ENABLE_EXT_PROC=true` explicitly.** It is on by default, but only an explicit setting (or an explicit `EXT_PROC_SOCK_PATH`) makes a listener that cannot start a startup error. Left at the default, a listener that cannot start is skipped with one log line so that a plain HTTP install still runs. Since 1.11.0 that line is INFO when only the gRPC libraries are missing, so watch the state below rather than the log. The Helm chart sets it from `extProc.enabled` (default `true`) and mounts the socket directory as a shared `emptyDir`.
- **Install the gRPC libraries.** The container image includes them. From PyPI they are the `ext-proc` extra: `pip install "llm-shield-proxy[ext-proc]"`, or with uv `uv pip install "llm-shield-proxy[ext-proc]" "betterproto>=2.0.0b6"`.
- **Keep `failure_mode_allow: false` in Envoy's `ext_proc` filter.** With `true`, Envoy forwards requests unprocessed, personal data included, whenever the listener is unreachable.
- **Watch the listener's state.** `/healthz` and `/readyz` report `ext_proc` as `running`, `disabled`, `not_installed` or `not_started`, and the `llm_shield_ext_proc_listener{state=...}` metric is 1 for the current state. Alert on anything but `running` where Envoy uses the listener.

### With the Helm chart

The chart sets `EXT_PROC_SOCK_PATH` to `/var/run/llm-shield/envoy/ext_proc.sock`. Use that path in
Envoy's `pipe` address. The volume `ext-proc-socket` is mounted at `/var/run/llm-shield`. Kubernetes
makes that folder as root, and the proxy, which is not root, may not change its mode. So the proxy
makes the `envoy` folder inside it, with mode `1770`, and the socket with mode `660`. Only user
10001 and group 10001 can open the socket. Every container in the chart's pod is in that group
(`fsGroup`), and only a container that mounts the volume can see the folder. The chart has no value
for an Envoy container: add it to the pod with your own tooling.

```mermaid
flowchart LR
    A[App Container] --> B(Envoy Sidecar)
    B <-->|gRPC ext_proc over UDS| C(LLM-Shield-Proxy)
    B --> D[Upstream LLM]
```

## Performance Profile
- **Overhead:** While avoiding extra TCP routing, this path still incurs gRPC message serialization, body buffering, and the CPU cost of the proxy's redaction processing. 

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ENABLE_EXT_PROC` | Enables the `ext_proc` gRPC listener alongside the HTTP application. Set it to `true` explicitly when Envoy uses the listener. The container image includes its gRPC libraries. From PyPI they are the `ext-proc` extra: `pip install "llm-shield-proxy[ext-proc]"`, or with uv `uv pip install "llm-shield-proxy[ext-proc]" "betterproto>=2.0.0b6"` (betterproto 2 is published only as pre-releases, and uv accepts one only when you name it yourself). | [View in deployment.md](/docs/deployment) |
| `EXT_PROC_SOCK_PATH` | The Unix Domain Socket path (default `/var/run/llm-shield/ext_proc.sock`; the Helm chart sets `/var/run/llm-shield/envoy/ext_proc.sock`). | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Streaming Responses:** The proxy processes Envoy's incoming `ResponseBody` chunks sequentially, applying the SSE Sliding-Window Buffer logic directly to the gRPC messages.
* **Request headers:** Envoy sends the request headers first (`request_header_mode: SEND`, as in the example configurations). The listener applies the same header rules as the HTTP proxy: it tells Envoy to remove the proxy's own headers and to replace detected values in the others, or, with `REQUEST_HEADER_PII_POLICY=block`, answers the client with `HTTP 400` and Envoy forwards nothing. See [request headers](/docs/features/data-protection-pii-redaction/request-field-coverage#request-headers). The `:path` pseudo-header and its query are scanned under `REQUEST_PATH_PII_POLICY`: a changed `:path` is sent back with `clear_route_cache`, `block` answers `HTTP 400`, and a URL over 128 pieces or 8,192 characters `HTTP 414`. See [URL path](/docs/features/data-protection-pii-redaction/request-field-coverage#url-path).
* **Request body:** The listener scans a JSON body of any root type. Before 1.9.0 a body that was a JSON list, string or number went upstream unchanged; only an object was scanned.
* **Refused requests:** A body the proxy refuses is answered to the client by Envoy, and nothing goes upstream. The status and JSON body are the ones the HTTP listener sends for the same body: `HTTP 400` for a body that is not JSON or not UTF-8, for nesting past the limit, and for a shape the proxy cannot inspect; `HTTP 413` for a blob refused by `UNMAPPED_BLOB_POLICY=block`, a full session vault, or text past `PAYLOAD_MAX_SCAN_CHARS`; `HTTP 503` `dlp_failure` when the scan fails. `ext_proc` has no `FAIL_OPEN` fallback: a scan failure is refused in both failure modes. A headers or body phase that fails for another reason also answers `HTTP 503` `dlp_failure`, so the request never depends on Envoy's `failure_mode_allow`. Up to 1.12.0 the body phase replaced such a body with an error body (`{"error": "Internal Shield Processing Error"}` or "Malformed JSON payload blocked by LLM-Shield") and Envoy sent that to the provider, so the client got the provider's answer to it.
* **Header Manipulation:** The proxy can instruct Envoy to inject `X-Shield-Attestation` receipts directly into the HTTP headers returning to the client using the gRPC `HeaderMutation` message.

## FAQ

**Q: Can I run this proxy without Istio or Envoy?**
A: Yes. The FastAPI HTTP path and the Envoy `ext_proc` path are separate deployment options. You only enable the one that fits your infrastructure topology.

## Practical Effect
This feature allows seamless integration into advanced service mesh architectures like Istio, allowing Envoy to handle the complex L7 routing while delegating the LLM-specific redaction payload processing to the Shield proxy via a highly efficient local socket.

## Related Tests
Tests: [`tests/test_grpc_ext_proc.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_grpc_ext_proc.py), [`tests/test_ext_proc_refusals_answer_the_client.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_ext_proc_refusals_answer_the_client.py).
