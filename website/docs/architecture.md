[⬅️ Back to README](/)

# Architecture and Data Flow

This document details the technical data flow of the LLM-Shield-Proxy.

## Overview

```mermaid
flowchart LR
    subgraph Net["Your network"]
        App["Your app, agent or RAG service<br/>(OpenAI SDK, LangChain, ...)"]
        GW["Optional: your AI gateway<br/>(LiteLLM, Kong, Envoy)"]
        subgraph Shield["LLM-Shield-Proxy"]
            Detect["1. Detect<br/>patterns, checksums,<br/>entropy, optional NER"]
            Mask["2. Replace with<br/>stand-ins"]
            Vault[("Session vault<br/>stand-in to real value<br/>(memory or Redis)")]
            Restore["4. Restore real values<br/>in the reply, including<br/>split stream events"]
            Audit[("Audit records<br/>types and counts only,<br/>hash-linked")]
        end
    end
    LLM["LLM provider<br/>(public API or internal<br/>model server)"]

    App -->|"prompt with real data"| GW --> Detect --> Mask
    Mask -.-> Vault
    Mask -->|"3. masked prompt"| LLM
    LLM -->|"reply with stand-ins"| Restore
    Vault -.-> Restore
    Restore -->|"reply with real data"| App
    Mask -.-> Audit
```

The provider gets the request with every value the detectors found replaced by a stand-in. A value
they miss is sent as written. The mapping from stand-in to real value stays in the session vault
inside your network: in memory for one worker, or in Redis when you run several. In
[air-gapped mode](features/air-gapped-egress.md) the masked request goes to an
internal model gateway instead of a public provider.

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
- **SCRUB:** Deletes the text entirely.
- **STATELESS_CRYPTO:** Replaces the text with AES-256-GCM ciphertext.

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
* A text value (message text, tool arguments and results, `/v1/guard/redact` texts) in which nothing is found is forwarded as the client wrote it, less the invisible characters. A full-width comma, a circled digit or a ligature in it is kept.
* A text value in which something is found is forwarded in its normalized form, with the stand-ins in it.
* The invisible characters (`INVISIBLE_CHARS_PATTERN` in `engines/pii_engine.py`) are removed from the text values that are scanned as text, with or without a finding: they can carry a value no detector reads, such as ASCII written in Unicode tag characters. This includes a zero-width joiner inside an emoji sequence and a zero-width non-joiner in Persian text.
* They are not removed from a base64 `data:` URI in which nothing is found, neither in the part before the comma (for example a `name=` parameter) nor in the decoded text: it is forwarded as written. A `data:` URI of binary data, an image for example, is forwarded as written too, in a media field or elsewhere. If something is found in the decoded text, the part before the comma loses them and the URI is rebuilt with the stand-in.
* JSON keys, headers, the request URL and identifiers (ids, model names, signatures) in which nothing is found are forwarded byte for byte, invisible characters included.
