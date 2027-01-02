[⬅️ Back to README](/)

# Architecture and Data Flow

This document details the technical data flow of the LLM-Shield-Proxy.

## Request Path

The proxy operates inside an operator-controlled network (e.g., a VPC). It acts as a transparent reverse proxy between client applications and external LLM providers.

```text
+-------------+         +-----------------------------------------------------------+          +---------------+
|             | (HTTPS) |                      IN-VPC PROXY                         | (HTTPS)  |               |
|   Client    |=======> |  +-----------------------------------------------------+  |=======>  | External LLM  |
| Application |         |  | 1. Ingress Scanning & 3-Tier Cascade Redaction      |  |          | (OpenAI,      |
|             | <=======|  |    - Pre-compiled Regex                             |  | <======= |  Anthropic,   |
+-------------+  (SSE)  |  |    - Local Shannon Entropy Scanner                  |  |  (SSE)   |  Gemini,      |
                        |  |    - Quantized ONNX BERT-NER (in-memory)            |  |          |  vLLM)        |
                        |  +-------------------------+---------------------------+  |          +---------------+
                        |                            |                              |
                        |  +-------------------------v---------------------------+  |
                        |  | 2. Configured Masking                               |  |
                        |  |    - SYNTHETIC, STRUCTURAL, SCRUB, STATELESS_CRYPTO |  |
                        |  +-------------------------+---------------------------+  |
                        |                            |                              |
                        |  +-------------------------v---------------------------+  |
                        |  | 3. Audit Metadata and Export                        |  |
                        |  |    - SHA-256 Predecessor Hash Chaining              |=============> To Datadog/Splunk
                        |  |    - Ed25519 Signatures                             |  |
                        |  +-------------------------+---------------------------+  |
                        |                            |                              |
                        |  +-------------------------v---------------------------+  |
                        |  | 4. Streaming Traffic Engineering & Rehydration      |  |
                        |  |    - Bounded SSE Sliding-Window Buffer              |  |
                        |  |    - Bounded JSON Recursion Parser                  |  |
                        |  +-----------------------------------------------------+  |
                        +-----------------------------------------------------------+
```

## Five Processing Stages

### Stage 1: Ingress Scanning
The proxy applies enabled detectors sequentially to outbound text payloads:
1. **Tier 1:** Pre-compiled regular expressions for structured identifiers. The built-in patterns use Python's `re` engine. Custom patterns (`CUSTOM_REGEX_PATH`) use `google-re2`.
2. **Tier 2:** Shannon entropy calculation for detecting unstructured secrets.
3. **Tier 3:** (Optional) Local ONNX BERT-NER model for conversational entity extraction.

### Stage 2: Masking
Detected PII is replaced before egress to the LLM. Available modes:
- **SYNTHETIC:** Generates fake, structurally similar data (e.g., a fake SSN).
- **STRUCTURAL_TAG:** Inserts a clear tag (e.g., `[EMAIL_1]`).
- **SCRUB:** Replaces the text with `[REDACTED]`. It is not restored.
- **STATELESS_CRYPTO:** Replaces the text with AES-256-GCM ciphertext.
- **HMAC:** Replaces the text with its type and a keyed digest. It is not restored.

### Stage 3: Tamper-Evident Auditing
The proxy generates an audit trail for security events:
- Events are linked via SHA-256 hashes to detect deletion or reordering.
- Events are signed via Ed25519 to verify origin authenticity.
- This layer logs security decisions (e.g., blocked tools) but does not record the raw PII itself.

### Stage 4: Streaming Rehydration
When the LLM streams the response back, the proxy must undo the masking.
- **Sliding-Window Buffer:** Rehydrates placeholders even if they are split across multiple Server-Sent Event (SSE) chunks.
- **Parser Bounds:** Protects against JSON recursion bombs (`max_depth = 20`) to prevent Denial of Service.

### Stage 5: Ephemeral Memory Eviction
For stateful masking (SYNTHETIC, STRUCTURAL), the proxy must remember the original text to rehydrate the response.
- State is kept in memory or Redis.
- Mappings expire automatically based on a configured TTL to ensure sensitive data is not retained indefinitely. 
- Stateless crypto masking bypasses this requirement entirely.

## Input Normalization
To prevent LLMs or attackers from bypassing detection using alternate text encodings:
* **Zero-Width Stripping:** Removes invisible characters (`\u200B`, `\u200D`).
* **BiDi Neutralization:** Strips Right-to-Left Overrides used for visual obfuscation.
* **Unicode Normalization:** Converts full-width and composed glyphs into canonical forms (NFKC) before scanning.

Normalization is for detection. What reaches the provider:
* A text value (message text, tool arguments and results, `/v1/guard/redact` texts) is forwarded as the client wrote it, with the stand-ins in place of what is found, less the invisible characters. A full-width comma, a circled digit or a ligature in it is kept.
* A value that is found is kept, and restored in the reply, in its normalized form.
* The invisible characters (`INVISIBLE_CHARS_PATTERN` in `engines/pii_engine.py`) are removed from the text values that are scanned as text, with or without a finding: they can carry a value no detector reads, such as ASCII written in Unicode tag characters.
* They are not removed from a base64 `data:` URI in which nothing is found, neither in the part before the comma (for example a `name=` parameter) nor in the decoded text: it is forwarded as written. A `data:` URI of binary data, an image for example, is forwarded as written too, in a media field or elsewhere. If something is found in the decoded text, the part before the comma loses them and the URI is rebuilt with the stand-in.
* JSON keys, headers, the request URL and identifiers (ids, model names, signatures) in which nothing is found are forwarded byte for byte, invisible characters included.
* One zero-width joiner between two emoji, and one joiner or non-joiner between two letters of Arabic, Persian, an Indian language, Burmese or Khmer, is part of the writing and is not removed.
