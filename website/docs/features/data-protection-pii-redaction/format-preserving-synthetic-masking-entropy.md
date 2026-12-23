# Format-Preserving Synthetic Masking & Entropy

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
**Synthetic Masking** replaces detected sensitive data with deterministic, format-aware substitutes instead of explicit tags (like `[EMAIL_1]`). For example, it replaces a real name with a synthetic name, or a real SSN with a structurally valid, reserved synthetic SSN.

> [!TIP]
> **Wondering what specific types of data are detected?** Check out the [Supported PII Types](supported-pii-types.md) guide for an exhaustive list.

## How It Works
Explicit tags (like `[EMAIL_1]`) can confuse tokenizers or alter model behavior. Synthetic masking provides a format-aware alternative that preserves the text's natural structure:

1. **Deterministic Mapping:** Within a configured scope, a detected value is consistently mapped to the same synthetic substitute. This preserves relationships (e.g., distinguishing between two different users in a conversation) without exposing real data.
2. **Coherent Substitution:** Substitutes respect mathematical formats and regional locales:
   - **Credit Cards:** A real Visa number is swapped with a synthetic, Luhn-valid Visa number.
   - **Emails:** `alex.smith@company.com` is swapped with a syntactically correct placeholder like `johndoe@fictional.net`.
   - **SSNs / Phone Numbers:** Replaced with structurally accurate synthetic values. *(Note: A realistic format does not mean the substitute is a valid or issued identifier).*
3. **Rehydration:** When the model outputs the synthetic token, the proxy intercepts it on the return path. If the token matches a retained mapping in the Vault, the proxy transparently restores the original value before sending the response to the client.

```mermaid
flowchart LR
    A[Real Data: John] --> B(Deterministic Seed)
    B --> C(Canonical Locale Generator)
    C --> D[Synthetic Data: Michael]
    D --> E[Egress to LLM]
```

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ENABLE_SYNTHETIC_SWAPPING` | Toggles between Synthetic Masking (`true`) and Structural Tagging (`false`). | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Referential Consistency:** Mapping consistency is scoped to the specific request or vault configuration. While it preserves basic relationships in the text, it does not guarantee unchanged model reasoning.
* **Stream Fragmentation:** Because synthetic substitutes lack explicit brackets (unlike `[TAGS]`), detecting them in fragmented SSE streams requires precise sliding window buffers. The proxy handles this transparently, but explicitly overlapping language tokens can cause edge cases.
* **Values With Nothing Between Them:** Two values written with nothing between them get one synthetic value, of the first value's type, and the reply restores both. Before 1.9.0 each got its own synthetic value; the two ran together as one word, and the reply did not restore either. Audit counts then count one value. Bracket tags (`[EMAIL_1][SECRET_KEY_1]`) are not joined. When two detected values touch each other and a letter or digit follows directly, the reply may keep the stand-in in synthetic mode, because the stand-in then reads as part of a longer word, and with `ENABLE_RESPONSE_PII_REDACTION` on a streamed reply may keep a bracket tag there too; both values are still replaced in the request.
* **Word Boundaries In The Reply:** A synthetic value that touches other text is restored only where it is no part of a longer word. One that holds a digit, an `@` or a `_` (a card, a phone number, an e-mail address) stays beside an ASCII letter, a digit `0` to `9` or `_`. A plain word (a name) stays also beside a Latin letter with an accent or any digit. Beside a letter of another script, such as Cyrillic, Arabic, Thai or Chinese, both are restored.

## FAQ

**Q: Can I turn off synthetic masking and use standard bracket tags instead?**
A: Yes. Set `ENABLE_SYNTHETIC_SWAPPING=false` to use structural tags like `[EMAIL_1]`. This is often preferred for rigid auditing scenarios where you want explicitly marked redactions.

**Q: Does generating synthetic data slow down the request?**
A: Generating synthetic data and performing Vault lookups adds minor overhead. Latency depends on the number of detected entities, payload size, and vault concurrency. You should benchmark the configured mode in your environment.

## Practical Effect
This feature replaces sensitive data with realistic, format-aware synthetic values. This often improves the grammatical coherence of LLM outputs compared to explicit tags. However, you should compare both modes on representative workloads to evaluate token usage, task quality, and downstream compatibility.

## Related Tests
Tests: [`tests/test_pii_engine.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_pii_engine.py).
