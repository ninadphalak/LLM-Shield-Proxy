# Bounded Asynchronous OpenTelemetry Tracing

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The proxy integrates with OpenTelemetry (OTel) to propagate W3C trace context and export traces asynchronously. It uses a bounded batch processor to minimize the impact of telemetry I/O on the primary request path.

## How It Works
The proxy delegates trace export to the standard OTel Python SDK.

1. **Context Extraction:** The proxy reads incoming W3C `traceparent` headers to join existing distributed traces.
2. **Span Creation:** The application creates spans and adds attributes during the request lifecycle.
3. **Batching:** Completed spans are pushed into the OTel SDK's bounded `BatchSpanProcessor`.
4. **Asynchronous Export:** A background worker flushes batches to `TELEMETRY_ENDPOINT_URL` over the network.

## Performance Profile
- **Overhead:** Using a background batch processor removes network latency from the proxy's critical path. However, span creation, attribute serialization, and memory allocation still consume CPU and RAM. It is not "zero overhead."

## Configuration Flags
Traces are off by default. They are exported only when the first two settings are both set.

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `TELEMETRY_ENABLED` | Set it to `true` to export traces (default `false`). | [View in deployment.md](/docs/deployment) |
| `TELEMETRY_ENDPOINT_URL` | The full OTLP/HTTP address of your collector, path included, such as `http://collector:4318/v1/traces`. The proxy also sends its usage count here unless `ANONYMOUS_USAGE_TRACKING=false`. | [View in deployment.md](/docs/deployment) |
| `TELEMETRY_API_KEY` | Sent as the `Authorization` header of the trace export. | [View in deployment.md](/docs/deployment) |

`OTEL_EXPORTER_OTLP_ENDPOINT` does not turn the export on and does not set its address. The
OpenTelemetry SDK itself reads `OTEL_TRACES_SAMPLER`, so that variable does work.

## Installed exporter
The proxy exports spans over OTLP/HTTP. A plain `pip install llm-shield-proxy` installs that
exporter (`opentelemetry-exporter-otlp-proto-http`) and no other. Before this release it also
installed the OTLP/gRPC exporter and `grpcio`, which the proxy never used. If you run the proxy
under `opentelemetry-instrument` with the gRPC exporter, install
`opentelemetry-exporter-otlp-proto-grpc` yourself.

## Implementation Details & Edge Cases
* **Queue Limits:** If your OTLP collector goes down or becomes slow, the proxy's internal span queue will fill up. Once full, the SDK will drop new spans to protect proxy memory and latency.
* **Data Privacy:** Spans should never contain protected PII or raw prompt text. They are meant for system observability, not data recording.
* **The web framework's own telemetry is off:** Newer FastAPI releases can record every request by themselves, with the raw path and query in the span and the error message in a log record. The proxy turns this off, and `FASTAPI_OTEL_AUTO_CONFIGURE=true` does not turn it on. Only the proxy's own spans are exported, unless you run the proxy under `opentelemetry-instrument` with a FastAPI instrumentation package: such a wrapper makes its own spans with the raw URL, and the proxy does not control them.
* **Errors:** A span that ends with an error has the status `ERROR` with the error's type name, and the type name in the `error.type` attribute. It holds no error message, no traceback and no exception event, because an error message can quote request text. The same holds for log lines, including the web server's own line for an unhandled error: it names the type and the place in the code (`file:line in function`).

## FAQ

**Q: Will tracing slow down my proxy requests?**
A: Generating spans has a small CPU cost. However, because the actual network export is handled asynchronously by the `BatchSpanProcessor`, network delays to the OTLP collector will not block proxy requests.

**Q: What happens if the proxy crashes before flushing the batch?**
A: The OTel SDK attempts a graceful shutdown flush, but in an abrupt termination (e.g., `SIGKILL` or OOM), any spans waiting in the memory queue will be lost.

## Practical Effect
This integration allows operators to observe proxy latency, errors, and security decisions in standard APM tools without tightly coupling proxy latency to telemetry collector performance.

## Related Tests
Tests: [`tests/test_tracing.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_tracing.py), [`tests/test_traces_and_logs_carry_error_types_only.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_traces_and_logs_carry_error_types_only.py).
