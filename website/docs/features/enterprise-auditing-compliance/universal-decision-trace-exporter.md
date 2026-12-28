# Decision Trace Exporter

[⬅️ Back to Features Catalog](/docs/features-overview)

**Important:** This is an integration primitive. The running proxy never calls it, so it does nothing in a normal proxy deployment unless you write custom Python code that does.

## What It Does
The **Decision Trace Exporter** is a Python class that packages the metadata of a tool decision into an OpenTelemetry (OTel) span. Your own code calls it for each decision.

## How It Works
If wired by custom code, the exporter turns the decisions passed to it into standard OTel `gen_ai.client.operation.tool_call` spans.

1. **Invocation:** Application code constructs a `DecisionTraceExporter` and invokes `record_decision(...)`.
2. **Span Emission:** The exporter maps the decision arguments into an OTel span and attaches the relevant metadata as span attributes.
3. **Dispatch:** The span enters the OTel pipeline. GRC transports can optionally receive a single-event OSCAL payload in a background task.

```mermaid
flowchart LR
    A[Custom caller invokes record_decision] --> B[Create one OTel span]
    B --> C[Export to OTel Collector]
```

## Performance Profile
- **Overhead:** Depends entirely on your OpenTelemetry SDK configuration (e.g., batch processors vs. synchronous exporters).

## Configuration Flags
The spans go out with the proxy's own [trace export](zero-overhead-opentelemetry-otel-tracing.md), which needs `TELEMETRY_ENABLED` and `TELEMETRY_ENDPOINT_URL`. There is no separate `ENABLE_DECISION_TRACES` flag; it must be wired by application code.

## Implementation Details & Edge Cases
* **Data Minimization:** Traces are designed to record *decisions* (e.g., "Tool blocked"), not the sensitive values that triggered them.
* **Trace Context:** The proxy parses incoming W3C `traceparent` headers to join existing distributed traces. Whether the upstream LLM provider propagates this context back to you depends on the provider.

## FAQ

**Q: Can I view these traces in Datadog, New Relic, or Honeycomb?**
A: Yes, as long as your collector supports OTLP. You must test the pipeline to ensure the specific span attributes map correctly in your observability tool.

**Q: Does this replace signed audit logs?**
A: No. OTel traces are typically sampled and have short retention periods. Formal compliance requires durable, immutable audit logs (like the hash-chained JSONL logs).

## Practical Effect
This class is a building block for developers extending the proxy. Once wired, it shows tool decisions in standard APM and observability dashboards, separate from formal audit evidence collection.

## Related Tests
Tests: [`tests/test_audit_remediation.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_audit_remediation.py).
