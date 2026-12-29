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
- **Start from the sample.** [`examples/integrations/envoy/envoy.yaml`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/examples/integrations/envoy/envoy.yaml) is the configuration CI runs with Envoy 1.36. Keep `timeout: 0s` on the route: Envoy ends a reply after 15 seconds by default, and streamed replies often run longer. Keep `request_header_mode: SEND`, `request_body_mode: BUFFERED`, `response_header_mode: SEND` and `response_body_mode: STREAMED`. With `request_body_mode: NONE` Envoy never shows the listener the body, so nothing in it is replaced. With `request_header_mode: SKIP` Envoy never shows it the URL and the headers, so nothing in them is replaced. A request larger than the buffer limit of the Envoy listener (1 MiB by default) gets `HTTP 413` from Envoy.
- **Share the socket.** The listener is a Unix socket at `EXT_PROC_SOCK_PATH`. Mount its directory in the proxy's and in Envoy's container, and give Envoy the same path in the `pipe` address of the cluster.
- **Run Envoy in group 10001.** Only user and group 10001, those of the proxy image, can open the socket. With the Envoy image set `ENVOY_GID=10001`; in Kubernetes set `runAsGroup: 10001` on the Envoy container. Otherwise Envoy logs "Permission denied", answers every request with `HTTP 500` and forwards nothing.
- **No key is needed.** The listener writes its stand-ins as encrypted tokens (`[ENC_v2_...]`), with a random key for each request and not with `SHIELD_ENCRYPTION_KEY`.
- **Keep `failure_mode_allow: false` in Envoy's `ext_proc` filter.** With `true`, Envoy forwards requests unprocessed, personal data included, whenever the listener is unreachable or fails.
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
* **Replies:** The listener reads replies of the content types `text/*`, JSON (`application/json`, `application/x-ndjson`, `application/jsonl`, `*+json`) and replies that name no type. A stream is read event by event as it arrives, with the limits of the HTTP proxy: text of more than 64 KiB in one event ends the stream with an error event. Any other reply is held until it is complete and then restored, up to `MAX_UPSTREAM_RESPONSE_BYTES` (256 MiB). A larger one is answered with `HTTP 502`, or cut off when it has already started. So is a reply whose texts with a restored value add up to more than 16 MiB: ask for such a reply in smaller parts. A held reply takes several times its size in memory: raise the memory limit of the pod for very large replies (one of 50 MB took about 340 MiB, and the Helm chart allows 256 MiB). Every other type, such as audio, images and file downloads, passes through as the provider sent it.
* **Compressed replies:** The listener removes `accept-encoding` from the request, as the HTTP proxy does, so replies arrive uncompressed. A reply that is compressed all the same passes through as it is, and a stand-in in it is not restored.
* **Request headers:** Envoy sends the request headers first (`request_header_mode: SEND`, as in the example configurations). The listener applies the same header rules as the HTTP proxy: it tells Envoy to remove the proxy's own headers and to replace detected values in the others, or, with `REQUEST_HEADER_PII_POLICY=block`, answers the client with `HTTP 400` and Envoy forwards nothing. See [request headers](/docs/features/data-protection-pii-redaction/request-field-coverage#request-headers). The `:path` pseudo-header and its query are scanned under `REQUEST_PATH_PII_POLICY`: a changed `:path` is sent back with `clear_route_cache`, `block` answers `HTTP 400`, and a URL over 128 pieces or 8,192 characters `HTTP 414`. See [URL path](/docs/features/data-protection-pii-redaction/request-field-coverage#url-path).
* **Request body:** The listener scans a JSON body of any root type. Before 1.9.0 a body that was a JSON list, string or number went upstream unchanged; only an object was scanned.
* **Refused requests:** A body the proxy refuses is answered to the client by Envoy, and nothing goes upstream. The status and JSON body are the ones the HTTP listener sends for the same body: `HTTP 400` for a body that is not JSON or not UTF-8, for nesting past the limit, and for a shape the proxy cannot inspect; `HTTP 413` for a blob refused by `UNMAPPED_BLOB_POLICY=block`, a full session vault, or text past `PAYLOAD_MAX_SCAN_CHARS`; `HTTP 503` `dlp_failure` when the scan fails. For the URL and the body this holds in both failure modes: `ext_proc` has no `FAIL_OPEN` fallback for them. When the scan of the headers fails, `SHIELD_FAILURE_MODE=FAIL_CLOSED` answers `HTTP 503` `dlp_failure`, and `FAIL_OPEN` removes the headers it could not scan and lets the request go on, as on the HTTP listener.
* **Websockets:** A websocket upgrade, such as for the Realtime API, is refused here too: the listener answers `HTTP 426` `websocket_not_supported`, also when `upgrade_configs` in Envoy allows websockets. The listener does not refuse other upgrades or `CONNECT` tunnels, so do not allow them in Envoy.
* **A reply scan that fails:** With `ENABLE_RESPONSE_PII_REDACTION` on and `SHIELD_FAILURE_MODE=FAIL_CLOSED`, a held reply is answered with `HTTP 502` (`reply_scan_failed`), and a stream ends with an error event. `FAIL_OPEN` sends the text not scanned.
* **Failures:** Any other error in the listener ends its gRPC stream with an error status. With `failure_mode_allow: false`, Envoy then answers the client with `HTTP 500` and forwards nothing. It does the same when the listener cannot be reached or stops during a request. An answer that takes longer than `message_timeout` (120 seconds in the sample) is an `HTTP 504`. If the reply has already started, Envoy cuts it off. With `failure_mode_allow: true`, Envoy forwards the request or the reply unprocessed in all these cases. `SHIELD_FAILURE_MODE` changes none of this.

## FAQ

**Q: Can I run this proxy without Istio or Envoy?**
A: Yes. The FastAPI HTTP path and the Envoy `ext_proc` path are separate deployment options. You only enable the one that fits your infrastructure topology.

## Practical Effect
This feature allows seamless integration into advanced service mesh architectures like Istio, allowing Envoy to handle the complex L7 routing while delegating the LLM-specific redaction payload processing to the Shield proxy via a highly efficient local socket.

## Related Tests
Tests: [`scripts/verify_envoy.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/scripts/verify_envoy.py) (a real Envoy, in CI), [`tests/test_ext_proc_over_grpc.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_ext_proc_over_grpc.py), [`tests/test_grpc_ext_proc.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_grpc_ext_proc.py), [`tests/test_ext_proc_refusals_answer_the_client.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_ext_proc_refusals_answer_the_client.py).
