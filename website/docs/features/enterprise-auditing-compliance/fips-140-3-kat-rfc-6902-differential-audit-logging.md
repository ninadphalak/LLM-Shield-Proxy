# FIPS 140-3 KAT & RFC 6902 Differential Audit Logging

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
This feature provides cryptographic self-tests at startup and a field for patch operations in the audit function, for code of your own. While useful for federal control evidence, it does not magically grant FIPS 140-3 validation or FedRAMP authorization to your deployment.

## How It Works

1. **Cryptographic KAT:** At startup, the proxy runs Known Answer Tests (KAT) for SHA-256 and AES-256-GCM. If `FIPS_STRICT_MODE=true`, a failure immediately aborts startup.
2. **RFC 6902 Mutation Metadata:** The audit function (`AuditLogger.log_redaction_event`) takes JSON Patch operations (e.g., `[{"op": "replace", "path": "/messages/0/content", "value": "***"}]`) from code that calls it, and writes them when `AUDIT_LOG_FORMAT=RFC6902_DIFF`. The proxy's own routes pass none, so the audit log of the running proxy holds no patch operations with either format. Its records give the type and the count of what was replaced, never the value.

```mermaid
flowchart TD
    A[Proxy Startup] --> B{Execute FIPS KAT}
    B -->|Fail| C[Crash Process]
    B -->|Pass| D[Accept Traffic]
    E[Your code: log_redaction_event with patch_operations] --> F{AUDIT_LOG_FORMAT}
    F -->|RFC6902_DIFF| G[Record with patch operations]
    F -->|STANDARD| H[Record without them]
```

## Performance Profile
- **Overhead:** The KAT runs only at startup.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `FIPS_STRICT_MODE` | Aborts startup if the application-level KAT fails. | [View in deployment.md](/docs/deployment) |
| `AUDIT_LOG_FORMAT` | `RFC6902_DIFF` writes the patch operations that code of your own passes to the audit function. It changes nothing in the records of the proxy's own routes. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Host OS Dependency:** A true FIPS claim requires a validated cryptographic module operated within its security policy. The proxy's application-level KAT does not confer this status on the host OS, OpenSSL, or Python environment.
* **Data Minimization:** The audit function writes the patch operations as they are passed. Leave original values out of them.

## FAQ

**Q: Does enabling `FIPS_STRICT_MODE` slow down the proxy?**
A: No, it only executes a fixed set of checks during startup. It does not slow down active request processing.

**Q: Can I show an auditor what was replaced in each request?**
A: The `PII_REDACTION_EVENT` record of a request gives the types and counts (`entity_breakdown`), with either format. It does not say where in the request each value was.

## Practical Effect
This feature enforces a narrow cryptographic self-test at startup and lets your own code add patch operations to audit records. It supports compliance evidence but does not replace formal module validation.

## Related Tests
Tests: [`tests/test_fips_and_audit_diff.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_fips_and_audit_diff.py).
