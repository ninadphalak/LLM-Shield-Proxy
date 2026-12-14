# Architecture and threat-model boundaries

This page is written for security reviewers. It says what LLM-Shield-Proxy does with a
request, where data lives while it does, what it connects to, and where its protection
stops. Every claim points to the code or setting that carries it. Where this page and
[`LIMITATIONS.md`](../LIMITATIONS.md) differ, `LIMITATIONS.md` is the authority.

Version covered: 1.12.x.

## 1. What the proxy is

A self-hosted reverse proxy that sits between your applications and an LLM provider
(OpenAI, Anthropic, Gemini, Bedrock, Ollama, vLLM and OpenAI-compatible upstreams). It runs
inside your network, under your control. There is no vendor-hosted service, no account, and
no update check (`SECURITY.md`, "Hearing about fixes").

For each request it:

1. scans the outbound body for sensitive values,
2. replaces each value it finds with a stand-in,
3. forwards the transformed request to the configured upstream,
4. restores the original values in the reply, including streamed (SSE) replies,
5. writes audit metadata about what it did, never the values themselves.

## 2. Data flow

```text
  Your network (operator-controlled)                                 Provider
 +--------------------------------------------------------------+
 |  Client app                                                  |
 |     |  (1) prompt with PII, TLS or mTLS optional              |
 |     v                                                        |
 |  +--------------------------------------------------------+  |
 |  | LLM-Shield-Proxy process                               |  |
 |  |  a. size/depth limits, Unicode normalization (detect)  |  |
 |  |  b. Tier 1 patterns  Tier 2 entropy  Tier 3 ONNX NER   |  |
 |  |  c. masking: SYNTHETIC | STRUCTURAL_TAG | SCRUB |      |  |
 |  |     STATELESS_CRYPTO                                   |  |
 |  |  d. vault: original <-> stand-in (memory or Redis,     |  |    (2) transformed
 |  |     TTL; none for SCRUB / STATELESS_CRYPTO)            |------->  request
 |  |  e. SSE sliding-window rehydration of the reply        |<-------  (3) reply with
 |  |  f. audit: categories + decisions, hash-chained,       |  |       stand-ins
 |  |     Ed25519-signed                                     |  |
 |  +--------------------------------------------------------+  |
 |     |  (4) reply with originals restored                     |
 |     v                                                        |
 |  Client app                                                  |
 +--------------------------------------------------------------+
```

The provider receives stand-ins for every value the detectors found. It does not receive
values the detectors missed (see section 6).

## 3. The six core properties, stated precisely

| Property | What is true | Where it stops | Code / setting |
| :--- | :--- | :--- | :--- |
| **Stateless operation** | The proxy keeps no database of prompts or replies. With `SHIELD_DEFAULT_MASKING_MODE=STATELESS_CRYPTO` it keeps no value mapping at all: each value travels inside the payload as AES-256-GCM ciphertext. With `SCRUB` there is nothing to restore. | The default mode is `SYNTHETIC`, which keeps a per-session mapping in process memory (or Redis if `REDIS_URL` is set) until its TTL. Plaintext always exists in process memory while a request is transformed. | `core/config.py` (`SHIELD_DEFAULT_MASKING_MODE`, `SHIELD_ENCRYPTION_KEY`), `engines/crypto_vault.py` |
| **Zero egress of detected values** | A value a detector finds is replaced before the upstream request is built. The conformance harness checks that its declared fixtures do not reach that boundary. | It is not a claim that the proxy makes no network calls (section 5), nor that every sensitive value is detected. | `engines/pii_engine.py`, `pii-leak-benchmark/` |
| **In-memory token vaulting** | Mappings are held in a bounded in-process LRU (`MAX_SESSION_VAULTS`, default 10,000) and expire after `SESSION_TTL_SECONDS` (default 3,600). Nothing is written to disk by the vault. | Mappings are plaintext for their lifetime. With Redis they are plaintext hash fields in Redis, protected only by Redis ACLs, TLS and TTL. Expiry is not proof of erasure from allocator memory, swap, crash dumps, Redis persistence or replicas. | `engines/vault.py`, `api/session_vaults.py` |
| **ReDoS resistance** | Operator-supplied patterns (`CUSTOM_REGEX_PATH`) are compiled with `google-re2`, which runs in linear time and cannot backtrack. If `google-re2` is missing, custom patterns are refused, not compiled with a backtracking engine. | The built-in Tier 1 patterns are fixed, maintainer-written expressions compiled with Python's `re`. They are bounded by input caps (`PAYLOAD_MAX_SCAN_CHARS`, 10 MiB; `MAX_PAYLOAD_SIZE_BYTES`; JSON depth limits), not by RE2. | `engines/pii_engine.py` (custom-pattern loader), `core/config.py` |
| **Local NER** | Tier 3 name (`PERSON`) detection runs an ONNX model in process with `onnxruntime`. The proxy never downloads a model. | No model ships with the package. Without `ONNX_MODEL_PATH`, name redaction is off entirely and does not fall back to heuristics. Accuracy depends on the model you supply. | `core/config.py` (`ONNX_MODEL_PATH`), `[onnx]` extra in `pyproject.toml` |
| **SSE re-hydration** | Streamed replies pass through a bounded sliding-window buffer so a stand-in split across chunks is still restored. Lines and expansion are capped. | Values are restored only in the known fields of each provider's stream format. A value the model paraphrases, truncates or re-encodes may not match. | `streaming/streaming.py`, `MAX_SSE_LINE_LENGTH` |

## 4. Where data exists

| Data | Location | Lifetime |
| :--- | :--- | :--- |
| Request and reply bodies | Process memory only | Duration of the request |
| Original-to-stand-in mapping | Process memory, or Redis if configured | Until `SESSION_TTL_SECONDS`, LRU eviction, or process exit |
| Encryption key (`SHIELD_ENCRYPTION_KEY`) | Operator-supplied environment or secret store | Operator-managed |
| Audit records | stdout (`best_effort`, default) or local JSONL (`durable`/`required`) | Operator's log pipeline and retention |
| Traces and metrics | Only if OpenTelemetry or Prometheus is enabled | Operator's backend |

Audit records hold categories, counts and decisions, not prompt text or matched values.
Errors, custom trace attributes and downstream log systems must still be checked by the
operator.

## 5. Every outbound connection

The proxy opens a connection only to destinations the operator configures:

| Destination | When | Setting |
| :--- | :--- | :--- |
| LLM provider | Every proxied request (the purpose of the proxy) | Upstream URL / provider settings |
| Egress gateway | Instead of direct upstream, in air-gapped mode | `AIR_GAPPED_MODE`, `EGRESS_GATEWAY_URL` |
| Redis | Only if set | `REDIS_URL` |
| HashiCorp Vault | Only if set | `VAULT_ADDR` |
| OPA policy server | Only if set | `OPA_URL` |
| Telemetry / SIEM forwarding | Off by default | `TELEMETRY_ENABLED`, `TELEMETRY_ENDPOINT_URL` |
| OTLP tracing exporter | Only if configured | OpenTelemetry settings |
| DNS | To resolve the above, and tool-call URLs checked by the egress guard | System resolver |

There is no phone-home, licence check or update check.

## 6. Threat model

### Trust boundaries

- **TB1, client to proxy.** Clients are authenticated by virtual key, JWT or DPoP where
  configured. Inbound TLS and mTLS are optional (`TLS_CERT_FILE`, `CLIENT_CA_FILE`).
- **TB2, proxy to provider.** The provider is trusted to process stand-ins, not originals.
  Outbound certificate verification and client certificates are supported
  (`OUTBOUND_CLIENT_CERT`).
- **TB3, proxy to its own dependencies.** Redis, Vault, OPA and log sinks are inside your
  trust boundary and must be secured by you.
- **TB4, operator.** Anyone with host, container, key or memory access to the proxy can see
  plaintext. The proxy does not defend against its own operator.

### In scope (the proxy defends against)

| Threat | Control |
| :--- | :--- |
| Detected PII or secrets reaching the provider | Three-tier detection, masking before egress |
| Values split across stream chunks | Sliding-window SSE buffer |
| Unicode tricks (full-width digits, zero-width, BiDi overrides) | NFKC normalization and invisible-character removal for detection |
| Regex denial of service from custom rules | RE2 compilation of custom patterns |
| Oversized or deeply nested payloads | Size, scan-length, SSE-line and JSON-depth limits; requests over the scan cap are refused, not forwarded |
| SSRF and DNS rebinding in tool calls | Egress guard rejects loopback, link-local and metadata addresses after resolution |
| Unauthorized tool use | MCP allowlists (empty list denies all), tool RBAC |
| Audit tampering within a supplied chain | SHA-256 predecessor links, Ed25519 signatures |
| DPoP proof replay | RFC 9449 `jti` replay cache |
| Markdown image exfiltration | Outbound query parameters in image URLs are sanitized |

### Out of scope (the proxy does not defend against)

- Sensitive values the detectors do not recognize. There is no completeness or recall claim
  on unlabelled traffic.
- Traffic that does not go through the proxy. Bypass prevention needs network policy, DNS,
  egress firewalls or a service mesh.
- A compromised host, container runtime, or anyone with memory, key or root access.
- Providers retaining or training on the stand-ins they receive. That is a contract matter.
- Images, binary attachments, and encoded runs beyond the documented inspection bounds.
  Multipart uploads and Gemini file uploads are refused with HTTP 400.
- Durable non-repudiation. Local audit files are not WORM; use
  [immutable retention](../website/docs/immutable-retention.md).
- Prompt injection in general. Only selected instruction-like patterns in tool content are
  neutralized.

## 7. Hardening checklist for production

1. Bind to localhost or a private network. The default `HOST` is `0.0.0.0`; restrict it with
   network policy.
2. Give each tenant its own virtual key, and use an unguessable `X-Session-ID` (UUID4) per
   conversation.
3. Choose `STATELESS_CRYPTO` or `SCRUB` if you want no value mapping held at all.
4. If you use Redis, enable TLS and ACLs, and disable RDB/AOF persistence for the vault database.
5. Set `AUDIT_DURABILITY=durable` or `required`, and ship the JSONL to WORM storage.
6. Disable swap and core dumps on proxy hosts.
7. Block direct egress from application hosts to provider endpoints, so the proxy cannot be
   bypassed.
8. Load and evaluate an ONNX NER model if names are in scope.
9. Run the `pii-leak-benchmark` harness against your own deployment and data shapes.

## Related

- [`SECURITY.md`](../SECURITY.md): vulnerability reporting and supported versions
- [`docs/COMPLIANCE.md`](COMPLIANCE.md): HIPAA, GDPR and SOC 2 guide
- [`LIMITATIONS.md`](../LIMITATIONS.md): the full boundary statement
