# Metrics and SIEM audit export

This page lists the Prometheus metrics the proxy exports, the fixed label values they use, and how to send the signed audit log to a SIEM (Splunk HEC or syslog over TLS) as raw records, OCSF events or ECS documents.

## Metrics

All metrics are served at `/metrics`. Every label value below comes from a fixed list or a capped set, so a busy proxy cannot create an unbounded number of time series. No label ever holds a virtual key secret, a session id, a client-supplied model string beyond the cap, or any request or response text.

| Metric | Type | Labels | What it measures |
| --- | --- | --- | --- |
| `llm_shield_requests_total` | Counter | `status_code`, `route`, `provider` | Every proxied request, by the status the client received. |
| `llm_shield_latency_seconds` | Histogram | `route`, `provider` | Time from receiving the request until the response headers were ready. |
| `llm_shield_upstream_latency_seconds` | Histogram | `provider`, `route`, `status_class` | One attempt to the provider, from send until its response headers arrived. Retries and failovers each count as an attempt. A connect or read failure is recorded with `status_class="error"`. |
| `llm_shield_stream_ttfb_seconds` | Histogram | `route`, `provider` | For streamed responses: time from receiving the request until the first byte of the body was sent to the client. |
| `llm_shield_requests_refused_total` | Counter | `reason`, `route` | Requests the proxy answered itself with an error, without the provider answering. |
| `llm_shield_audit_siem_events_total` | Counter | `sink`, `outcome` | Audit records the SIEM sink handled: `sent`, `retried` or `dropped`. |
| `llm_shield_audit_siem_queue_depth` | Gauge | `sink` | Audit records waiting in this process's SIEM queue. |
| `audit_events_dropped_total` | Counter | `sink` | Audit records dropped. The SIEM sink adds `siem_queue` (queue full) and `siem_delivery` (delivery given up). |
| `llm_shield_tokens_total` | Counter | `virtual_key_id`, `model`, `type` | Tokens per virtual key id and model, as before. Each label is now capped (see below). |

The label changes are additive: existing metric names did not change, and queries that sum over a metric keep working. A query that matches a series by its exact label set (for example a recording rule with `without()`) may need the new labels added.

### Label values

`route` is the family of the request path:

`chat_completions`, `completions`, `responses`, `messages`, `embeddings`, `models`, `gemini_generate`, `ollama`, `audio`, `images`, `moderations`, `files`, `batches`, `other`.

`provider` is the class of the upstream host. A host matches only on its exact domain or a true subdomain, so a lookalike domain is reported as `other`:

`openai`, `azure_openai`, `anthropic`, `gemini`, `vertex_ai`, `bedrock`, `mistral`, `cohere`, `groq`, `together`, `fireworks`, `deepseek`, `xai`, `perplexity`, `openrouter`, `local`, `private_network`, `other`, `none`.

`local` covers loopback, `localhost`, `host.docker.internal` and `ollama`. `private_network` covers private IP addresses, single-label host names and in-cluster suffixes such as `.svc` and `.cluster.local`. `none` means the request never reached the point of choosing an upstream.

`status_class` is `1xx`, `2xx`, `3xx`, `4xx`, `5xx`, or `error` when no response arrived.

`reason` on `llm_shield_requests_refused_total` is one of:

`unauthenticated`, `forbidden`, `dlp_failure`, `blast_radius`, `circuit_breaker`, `canary_tripwire`, `rate_limited`, `scan_budget_exceeded`, `unmapped_blob`, `request_header_pii`, `mcp_tool_name_pii`, `vault_entry_limit`, `invalid_request`, `payload_too_large`, `request_timeout`, `misconfigured`, `unavailable`, `proxy_error`, `other`.

The reason comes from the error `type` in the proxy's own error body, matched against a fixed list, and otherwise from the HTTP status. A provider's own 4xx or 5xx is not a refusal: it shows up in `llm_shield_upstream_latency_seconds` with its `status_class`. A canary tripwire that fires on a provider response is counted as `canary_tripwire` even though the provider answered.

### Caps

| Setting | Default | Applies to |
| --- | --- | --- |
| `METRICS_MAX_VIRTUAL_KEY_LABELS` | `500` | Distinct `virtual_key_id` values on `llm_shield_tokens_total`. |
| `METRICS_MAX_MODEL_LABELS` | `200` | Distinct `model` values on `llm_shield_tokens_total`. |

Once a cap is reached, new values are reported as `other`. `0` turns a cap off. The caps are per process.

### Alerts and dashboard

When `prometheus.prometheusRule.enabled=true`, the Helm chart adds these alerts next to the existing ones:

| Alert | Fires when | Severity |
| --- | --- | --- |
| `LLMShieldCanaryTripwire` | A canary tripwire refused a request in the last 5 minutes. | critical |
| `LLMShieldAuditEventsDropped` | Any audit record was dropped in the last 10 minutes. | critical |
| `LLMShieldAuditSiemBacklog` | More than 1000 records waited in a SIEM queue for 10 minutes. | warning |
| `LLMShieldUpstreamLatencyHigh` | A provider's p95 latency for successful attempts stayed above 30 seconds for 10 minutes. | warning |

A Grafana dashboard that uses these metrics is in `deploy/grafana/llm-shield-proxy-dashboard.json`. Import it and pick your Prometheus data source.

## Audit schema

Every audit record carries `schema_version` (currently `1.0`). The JSON Schema for version 1 is in the package at `llm_shield_proxy/observability/schemas/audit-event.v1.schema.json` and is served at `GET /api/v1/audit/schema`. It describes each event type and its fields and rejects fields it does not know, so a test fails if a new field is added to a record without a schema change.

Versioning rules:

- A new optional field or event type raises the minor version (`1.1`).
- Removing or renaming a field, or changing its meaning, raises the major version and ships a new schema file next to the old one.

## SIEM sink

The SIEM sink sends each signed audit record to a network receiver after it is written to the hash chain. It is off by default.

### Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `AUDIT_SIEM_SINK` | `none` | `none`, `splunk_hec` or `syslog`. |
| `AUDIT_SIEM_URL` | | Splunk: the HEC event endpoint, for example `https://splunk.example.com:8088/services/collector/event`. Syslog: `tls://host:6514`. |
| `AUDIT_SIEM_FORMAT` | `raw` | `raw` (the signed record as written), `ocsf` or `ecs`. |
| `AUDIT_SIEM_TOKEN_FILE` | | Splunk HEC token file. Wins over `AUDIT_SIEM_TOKEN`. |
| `AUDIT_SIEM_TOKEN` | | Splunk HEC token, if no file is used. |
| `AUDIT_SIEM_SPLUNK_INDEX` | | Splunk index. Empty uses the token's default. |
| `AUDIT_SIEM_SPLUNK_SOURCETYPE` | | Empty means `llm_shield:audit`, `llm_shield:audit:ocsf` or `llm_shield:audit:ecs` by format. |
| `AUDIT_SIEM_SOURCE` | `llm-shield-proxy` | Splunk `source` field. |
| `AUDIT_SIEM_SYSLOG_FACILITY` | `13` | Syslog facility (13 is "log audit"). |
| `AUDIT_SIEM_CA_FILE` | | CA bundle used to verify the receiver. Empty uses the system store. |
| `AUDIT_SIEM_CLIENT_CERT_FILE`, `AUDIT_SIEM_CLIENT_KEY_FILE` | | Client certificate for mutual TLS. |
| `AUDIT_SIEM_ALLOW_INSECURE` | `false` | Allow `http://` or `tcp://` without TLS. Only for a receiver on the same host or a test. |
| `AUDIT_SIEM_QUEUE_SIZE` | `10000` | Records the per-process queue holds. |
| `AUDIT_SIEM_BATCH_SIZE` | `100` | Records sent per request. |
| `AUDIT_SIEM_FLUSH_INTERVAL_SECONDS` | `1` | Longest wait before a partial batch is sent. |
| `AUDIT_SIEM_TIMEOUT_SECONDS` | `5` | Network timeout for one send. |
| `AUDIT_SIEM_MAX_RETRIES` | `5` | Retries before a batch is dropped, in `best_effort` mode only. |
| `AUDIT_SIEM_ENQUEUE_TIMEOUT_SECONDS` | `1` | How long a request waits for queue space in `durable` and `required` mode. It never exceeds half of `AUDIT_ENQUEUE_TIMEOUT_SECONDS`. |

The proxy refuses to start if the settings are inconsistent, for example a sink with no URL, a URL with a user name or password in it, a plain-text URL without `AUDIT_SIEM_ALLOW_INSECURE`, or a Splunk sink without a token. The error never repeats the token.

### Delivery and back pressure

The sink has its own queue and worker thread, so a slow receiver does not slow down requests unless the durability mode asks for it. Behaviour follows `AUDIT_DURABILITY`:

| Mode | Queue full | Receiver down or failing |
| --- | --- | --- |
| `best_effort` | The record is dropped at once and counted in `audit_events_dropped_total{sink="siem_queue"}`. | Each batch is retried `AUDIT_SIEM_MAX_RETRIES` times with backoff, then dropped (`siem_delivery`). |
| `durable` | The request waits up to `AUDIT_SIEM_ENQUEUE_TIMEOUT_SECONDS` for space, then the record is dropped (`siem_queue`). The request still succeeds. | The batch is retried with backoff (up to 30 seconds between tries) until it is delivered. |
| `required` | Same wait. If there is still no space, the request fails with the same audit error as a failed durable write. | Same as `durable`. |

In every mode the record is already in the hash chain and, for `durable` and `required`, in `AUDIT_DURABLE_PATH` before it is queued for the SIEM. A SIEM failure never changes the chain, so the durable file stays the source of truth and can be replayed into the SIEM later.

A receiver that rejects a batch as invalid (a 4xx other than 401, 403, 408 or 429) is not retried: the batch is dropped and counted, because sending it again cannot succeed.

### What the sink sends

The sink sends only what is in the signed audit record. Audit records never hold original sensitive values: redacted entities are recorded by type and count, and request ids, key ids and hashes are recorded instead of content. The OCSF and ECS mappings are built from the same record and add no fields from the request. Tests send requests that contain personal data through each format and check that none of it reaches the receiver.

With `raw`, the event is the exact signed line, so a receiver can check the signature and hash chain with `llm-shield-proxy audit-verify`. With `ocsf` and `ecs`, the exact signed line is kept in `raw_data` (OCSF) or `event.original` (ECS) for the same check.

### Splunk HEC

Each batch is one POST of newline-separated HEC events with the header `Authorization: Splunk <token>`. The HEC `time` is the record's timestamp, and `host` is the proxy instance id.

### Syslog

Each record is one RFC 5424 message over TLS (RFC 5425), using octet-counting framing. `APP-NAME` is `llm-shield-proxy`, `PROCID` is the worker process id, `MSGID` is the event name and the message body is the record in the chosen format. Severity is mapped from the record's severity.

### OCSF and ECS mapping

The OCSF mapping targets OCSF 1.3.0 and the ECS mapping targets ECS 8.11.0.

| Audit event | OCSF class | OCSF action / disposition | ECS `event.category` / `event.type` |
| --- | --- | --- | --- |
| `PII_REDACTION_EVENT` | Detection Finding (2004) | Modified / Corrected | `intrusion_detection` / `change` |
| `BLAST_RADIUS_EXCEEDED` | Detection Finding (2004) | Denied / Blocked | `intrusion_detection` / `denied` |
| `CANARY_TRIPWIRE_TRIGGERED` | Detection Finding (2004) | Denied / Blocked | `intrusion_detection` / `denied` |
| `CIRCUIT_BREAKER_TRIPPED` | Detection Finding (2004) | Denied / Blocked | `intrusion_detection` / `denied` |
| `UNMAPPED_BLOB_FORWARDED`, request header, query parameter and path events | Detection Finding (2004) | From the record's `action` (blocked, dropped or redacted) | `intrusion_detection` |
| `security_event` (for example `*_forbidden`, `*_violation`, `*_pii`) | Detection Finding (2004) | Denied / Blocked | `intrusion_detection` / `denied` |
| `PROXY_TRAFFIC_EVENT` | HTTP Activity (4002) | Activity by HTTP method | `web` / `access` |
| `PROXY_STARTUP`, `PROXY_RESUME` | Application Lifecycle (6002) | Start | `process` / `start` |
| Anything else | Base Event (0) | | `web` / `info` (`configuration` / `info` for RBAC events) |

Common OCSF fields: `metadata.version`, `metadata.product`, `metadata.uid` (the record hash), `metadata.correlation_uid` (the request id), `metadata.sequence`, `device.hostname` (the instance id), `time`, `severity_id`, `raw_data` and `unmapped` (the record's own fields). Redacted entity types become `observables`.

Common ECS fields: `@timestamp`, `event.action` (the audit event name), `event.dataset` (`llm_shield.audit`), `event.severity`, `event.sequence`, `event.hash`, `event.original`, `service.name`, `host.name`, `process.pid` and `llm_shield.*` for the record's own fields.

The mappings are tested against the class and field names above. They have not been run through an OCSF schema validation server, so check them in your SIEM before you build detections on them.
