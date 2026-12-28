# Operations Runbook

This guide covers operational signals, monitoring, and incident response.

## 1. Prometheus Alerting Rules

LLM-Shield-Proxy exposes Prometheus metrics at `/metrics`. Define alert thresholds based on your deployment's baseline.

| Signal | Condition to Alert | Mitigation |
| :--- | :--- | :--- |
| `llm_shield_latency_seconds` (histogram) | P99 exceeds your SLO | Check CPU saturation and detector load. Scale proxy replicas. |
| `llm_shield_pii_redacted_total` | Spikes above baseline | Investigate traffic mix or malformed clients. Could indicate bulk data exfiltration attempt. |
| `llm_shield_requests_total{status_code="503"}` | Rises above baseline | With `REDIS_URL` set, check `redis` in `/readyz`. If it is `degraded`, check Redis network connectivity and authentication. Other faults also answer 503. |
| `CIRCUIT_BREAKER_TRIPPED` (audit log event) | Spikes above baseline | Review session IDs; agents may be stuck in polling loops or repeatedly triggering tool failures. |

The latency and request metrics cover the provider routes, not `/v1/guard/*`, `/v1/mcp` or `ext_proc`. For a streamed reply, the latency ends when the reply starts. There is no metric for Redis errors or for agent breaker trips.

## 2. Redis Sizing

If you use Redis for stateful PII mapping (`REDIS_URL`):
- Provision adequate RAM on the external Redis cluster.
- Monitor `used_memory`, `used_memory_rss`, and eviction rates.
- **Set a strict TTL:** Configure `SESSION_TTL_SECONDS` to automatically expire mappings and reclaim memory based on your maximum required chat session length. The values of Responses API requests without a session id have their own time, `NEXT_TURN_VALUES_SECONDS` (8 hours).

## 3. Incident Response for Data Leaks

If you suspect sensitive data leaked to an upstream provider:
1. **Preserve Evidence Safely:** Do not copy or paste the suspected PII into plaintext ticketing systems (e.g., Jira, Slack).
2. **Review Audit Logs:** Retrieve the hash-chained audit events for the relevant timeframe.
3. **Verify Signatures:** Use `llm-shield-proxy audit-verify` on the log files, and `llm-shield-proxy audit-checkpoint-verify` with `--audit-log` to compare them with their checkpoint. See [Immutable Retention and Checkpoints](/docs/immutable-retention#5-verify).
4. **Identify the Caller:** Check `virtual_key_id`, `session_id` and `request_id` (the `X-Request-ID` reply header) in the verified audit log. The audit log holds no IP address. For the client address, use the server's access log lines on stdout, or the logs of your load balancer or reverse proxy.
