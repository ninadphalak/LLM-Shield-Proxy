[⬅️ Back to README](/)

# Security Threat Model and Controls

## OWASP Top 10 for LLMs Mapping

| OWASP Threat | LLM-Shield-Proxy Mitigation |
| :--- | :--- |
| **LLM01: Prompt Injection** | Pattern neutralization for selected instruction-like text in tool content. Not a general prompt-injection defense. |
| **LLM02: Insecure Output Handling** | Limits JSON/SSE parsing depth. Shows a placeholder for a value inside a URL of a reply, unless the caller sent that URL. |
| **LLM04: Model Denial of Service** | Buffer, recursion, and payload size limits mitigate basic resource exhaustion attacks. |
| **LLM06: Sensitive Information Disclosure** | 3-tier detection cascade redacts recognized PII before egress. |
| **LLM07: Insecure Plugin Design** | Enforces JWT/DPoP authentication and RBAC policies on tool calls. |
| **LLM08: Excessive Agency** | MCP tool allowlist policies. Agent loop circuit breaker stops repetitive polling. |

## 22-Vector Threat Matrix Verification

The project includes automated adversarial testing for specific threat vectors.

| Threat Vector | Proxy Defense Mechanism |
| :--- | :--- |
| **Streaming Packet Splitting** | Sliding-window prefix-overlap buffer holds incomplete tokens. |
| **Early Stream Termination** | Deterministic buffer flush on upstream disconnect. |
| **Unicode Smuggling** | The detectors read each text normalized (Unicode NFKC, zero-width and other invisible characters removed), so a value in full-width digits or with a zero-width space inside is found. Normalization is for detection. A text value in which nothing is found is forwarded as written, less the invisible characters, except a base64 `data:` URI, which is forwarded as written whole, invisible characters in the part before its comma included. A text value in which something is found is forwarded normalized, with the stand-ins in it. JSON keys, headers and identifiers in which nothing is found are forwarded byte for byte, and so is a binary `data:` URI. |
| **BiDi Evasion** | Strips Right-to-Left Overrides before regex matching. |
| **Base64 Obfuscation** | Skips inspection inside long Base64 payloads to prevent ReDoS, while preserving boundary detection. |
| **Markdown Image Exfiltration** | A stand-in inside a URL of a reply is not restored: the URL shows a placeholder such as `[EMAIL_1]` or `[EMAIL_REDACTED]`. So a client that loads an image or opens a link does not send the value to the server of that URL. The exceptions are a URL the caller sent, and a host that is the caller's own IP address. This covers images in the usual written forms, links and HTML, whole and streamed, in every mode that restores. Use the HTTP proxy for streamed replies: the Envoy `ext_proc` listener does not apply the rule to a URL that goes on from one event to the next. The address of an inline `http(s)` image that holds a value or its stand-in is also replaced with `[IMAGE_EXFILTRATION_BLOCKED]`, except in `STATELESS_CRYPTO` mode. Other images are shown. What the rule does not read is in [LIMITATIONS.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LIMITATIONS.md). |
| **JSON Recursion Bomb** | Strict parsing depth limit (`max_depth=20`). |
| **Slowloris Memory Exhaustion** | 64KB buffer limit and 1MB SSE line limit. |
| **SSRF / DNS Rebinding** | Resolves all domains in tool calls and rejects loopback, link-local, and cloud metadata IPs. |
| **Audit Log Tampering** | SHA-256 hash chaining and Ed25519 digital signatures. |
| **DPoP Proof Replay** | RFC 9449 `jti` replay cache rejects reused cryptographic proofs. |

## Vulnerability Reporting

The project publishes security fixes for the latest release line only. 

**Do not open a public GitHub issue for a vulnerability.** Report it through [GitHub private vulnerability reporting](https://github.com/ninadphalak/LLM-Shield-Proxy/security/advisories/new). The report stays private until a fix is published.

Include the affected version, the configuration and the smallest reproduction you can.

This is a single-maintainer project. There is no guaranteed response time. The full policy is in [SECURITY.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/SECURITY.md).
