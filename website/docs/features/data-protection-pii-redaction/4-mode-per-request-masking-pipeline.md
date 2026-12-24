# 4-Mode Per-Request Masking Pipeline

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **4-Mode Per-Request Masking Pipeline** allows an authorized request to select one of four masking representations via an HTTP header. This selection dictates *how* detected sensitive values are represented in the outgoing request, not *which* values are detected. Administrators can override this header via policy.

## How It Works
The proxy reads the `X-Shield-Masking-Mode` header and stores the allowed setting in a `ContextVar` for the duration of the request.

The available modes are:
1. **`SYNTHETIC` (Default):** Replaces detected entities with deterministic, format-aware substitutes (e.g., synthetic SSNs, or names when a [name model or service](bring-your-own-name-model.md) is configured). This retains syntax for downstream validation, though task quality remains workload-dependent.
   A hash or a number keeps its shape. A value found as `SECRET_KEY` that is 7 to 64 hex digits in one letter case (a commit hash, digest or trace id) gets other hex digits of the same length and letter case; a value of hex letters only gets hex letters only. A number found as `PHONE`, `LONG_DIGIT_RUN` or `MRN` with 7 digits or more, at most 64 characters, and only `.`, `-`, `_`, `/`, `:` or spaces between them (a build or order number, a timestamp) gets other digits with each separator in place. A number written as a phone number, with `+` or brackets, or grouped as `555-0132` or `415-555-0132`, keeps the phone stand-in. A phone number in another national format, such as `020 7946 0958`, gets other digits in the same groups. Every other type gets a stand-in of its type, as before: names, e-mail addresses, SSNs, card numbers, IP addresses, passwords, keys with a known prefix, and every custom type, whatever its name. A public IP address gets a public stand-in, IPv4 for IPv4 and IPv6 for IPv6, so the MCP egress check does not refuse a call for an address the caller did not send.
2. **`STRUCTURAL_TAG`:** Replaces entities with explicit, bracketed placeholders (e.g., `[EMAIL_1]`). This is ideal for legacy compliance pipelines or explicit regex auditing.
3. **`SCRUB`:** Replaces a detected value with `***` and does not create a rehydration mapping. It acts as a one-way redaction. 
4. **`STATELESS_CRYPTO`:** Secures data in-transit using AES-256-GCM envelope encryption directly within the payload, bypassing the need for Redis storage.
5. **`HMAC`:** Replaces a value with its type and an HMAC-SHA256 digest, so the same value always gets the same marker. One-way, like `SCRUB`. It needs `SHIELD_WATERMARK_SECRET`: with `HMAC` as the default mode, or as a role's own mode, the proxy does not start without that secret.

```mermaid
flowchart TD
    A[Client Request + Header] --> B(Check X-Shield-Masking-Mode)
    B -->|SYNTHETIC| C[John -> Michael]
    B -->|STRUCTURAL_TAG| D[John -> PERSON_1]
    B -->|SCRUB| E[John -> ***]
    B -->|STATELESS_CRYPTO| F[John -> enc_9f...]
```

The names in the diagram are replaced only when a [name model or a name service](bring-your-own-name-model.md)
is configured.

## What a real model does with stand-ins

A model can rewrite a stand-in. It may write a number in another format, or a date in words. The
proxy looks for the stand-in as it sent it, so a rewritten one usually cannot be turned back into
your value.

- In `SYNTHETIC` mode (the default) the reader then sees a realistic value that is not the real one.
- In `STRUCTURAL_TAG` mode the reader sees the tag, or the model asks for the value.

So:

- Prefer `STRUCTURAL_TAG` for chat, summaries, e-mail and translation.
- Prefer `SYNTHETIC` for agents whose tool calls must carry the values. A model keeps a realistic
  value intact in tool arguments more often than a tag.

Set the mode with `SHIELD_DEFAULT_MASKING_MODE`, or for one request with the
`X-Shield-Masking-Mode` header.

We measured this once, in December 2026: one model (`gemini-3.1-flash-lite`), one run, 12 kinds of
ordinary tasks with invented data, 168 replies in each mode. A name service that knew the invented
names was configured.

| Mode | Every value in the reply was exact | A wrong value that looked real |
| :--- | :--- | :--- |
| `SYNTHETIC` | 65% | 35% |
| `STRUCTURAL_TAG` | 83% | 0% |

The figures come from the code of that day. They say nothing about another model or your tasks, so
test with your own.

## Configuration Flags

| Header / Override | Description | Linked Guide |
| :--- | :--- | :--- |
| `X-Shield-Masking-Mode` | HTTP header to dynamically set the mode (`SYNTHETIC`, `STRUCTURAL_TAG`, `SCRUB`, `STATELESS_CRYPTO`). | [View in POLICIES.md](/docs/policies) |
| `SHIELD_DEFAULT_MASKING_MODE` | The global default mode if the client does not specify the header. A role can set its own. | [View in deployment.md](/docs/deployment) |
| `enforced_masking_mode` (role, `policies.yaml`) | Pins the role to one mode. The header is ignored. An unknown mode stops the start. | [View in POLICIES.md](/docs/policies) |
| `allowed_masking_modes` (role, `policies.yaml`) | List of modes a client may pick with the header. A header outside the list is rejected with `403`; with no header the role's default applies. | [View in POLICIES.md](/docs/policies) |

Resolution order: the role's `enforced_masking_mode`, then the header (checked against `allowed_masking_modes` when set), then `SHIELD_DEFAULT_MASKING_MODE`. The same rules apply on the proxy and on the `/v1/guard/*` API.

```yaml
roles:
  compliance_scrub:
    enforced_masking_mode: SCRUB        # header ignored
  partner:
    SHIELD_DEFAULT_MASKING_MODE: SCRUB
    allowed_masking_modes: [SCRUB, HMAC] # SYNTHETIC/STRUCTURAL_TAG/STATELESS_CRYPTO -> 403
```

## Implementation Details & Edge Cases
* **Request Isolation:** Mode overrides use `contextvars.ContextVar` for explicit context propagation. Concurrency tests cover task creation, background work, and exception paths to prevent context bleed.
* **Vault Behavior:** `STATELESS_CRYPTO` encrypts data in place and does not utilize the Redis TTL Vault for the payload.
* **URLs in a Reply:** In every mode that restores (`SYNTHETIC`, `STRUCTURAL_TAG`, `STATELESS_CRYPTO`), a stand-in inside a URL of the reply is not restored, unless the caller sent that same URL or the stand-in is an IP address and the whole host. A link the model builds from a replaced value shows a placeholder: the tag or token as it is, and `[EMAIL_REDACTED]` (with the type of the value) in place of a synthetic value.

## FAQ

**Q: Does allowing clients to set this header bypass security?**
A: The header does not control which entities are detected, but the representation matters: `SYNTHETIC`, `STRUCTURAL_TAG` and `STATELESS_CRYPTO` keep the value recoverable, while `SCRUB` retains nothing. Use the role's `allowed_masking_modes` or `enforced_masking_mode` to stop callers from choosing a mode the role should not use.

**Q: Can I force all clients to use a specific mode and ignore the header?**
A: Yes. Set `enforced_masking_mode` for the specific role in `policies.yaml`. The resolved policy overrides the client's header.

**Q: Why use `SCRUB` if it removes context from the LLM?**
A: `SCRUB` replaces a detected value with a short marker (`***`) and deliberately prevents rehydration. This is useful when the LLM absolutely does not need the original context and you want to ensure the data cannot be recovered on the return path.

## Practical Effect
This feature allows an authorized caller (or centralized policy) to choose between synthetic substitution, structural tags, one-way scrubbing, and cryptographic masking. Entity detection logic and access control operate independently of this choice.

## Related Tests
Tests: [`tests/test_pii_engine.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_pii_engine.py), [`tests/test_audit_2026_10_crypto_guard.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_audit_2026_10_crypto_guard.py).
