# 5-Mode Per-Request Masking Pipeline

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **5-Mode Per-Request Masking Pipeline** allows an authorized request to select one of five masking representations via an HTTP header. This selection dictates *how* detected sensitive values are represented in the outgoing request, not *which* values are detected. Administrators can override this header via policy.

## How It Works
The proxy reads the `X-Shield-Masking-Mode` header and stores the allowed setting in a `ContextVar` for the duration of the request.

The available modes are:
1. **`SYNTHETIC` (Default):** Replaces detected entities with deterministic, format-aware substitutes (e.g., synthetic SSNs, or names when a [name model or service](bring-your-own-name-model.md) is configured). This retains syntax for downstream validation, though task quality remains workload-dependent.
   A hash or a number keeps its shape. A value found as `SECRET_KEY` that is 7 to 64 hex digits in one letter case (a commit hash, digest or trace id) gets other hex digits of the same length and letter case; a value of hex letters only gets hex letters only. A number found as `PHONE`, `LONG_DIGIT_RUN` or `MRN` with 7 digits or more, at most 64 characters, and only `.`, `-`, `_`, `/`, `:` or spaces between them (a build or order number, a timestamp) gets other digits with each separator in place. A phone number that is found as one value gets another phone number written the same way, with the same groups, separators and brackets: `(415) 555-0132` can become `(628) 214-7730`. An international number with eight digits in its last group, and some with seven (`+49 151 50211750`, `+353 87 1234567`), is found as two values and gets two stand-ins, which are not written like it. Every digit is drawn, the country code too: `+49 30 445137` can become `+57 56 448162`. Only a `0` that belongs to the way of writing stays: `00` before a country code and the `0` at the start of a national number, which say nothing about the person. A UK style number of five and six digits always starts with `07`, whatever its own digits are. The stand-in leaves out an extension (`x204`), and the reply gets the number back with it. With `PHONE_STAND_IN_KEEPS_PREFIX=true` part of the number stays, and the provider sees it. For the US and Canada that is only the country code, if it is written. Elsewhere it is the country code, the `0` before a national number and one national digit, so a mobile number stays a mobile number in most countries. In a few places that one digit is the whole area code (`+33 1`, `+81 3`, `+61 2`, `+353 1`), so the region is visible. An IBAN gets another IBAN of the same country, with the same length and valid check digits, written without spaces: the provider sees the country, which is not treated as a secret, and every account character is drawn. A token with a known public prefix gets a made-up token with the same prefix (GitHub, GitLab, OpenAI, Anthropic, OpenRouter, Slack, Stripe, Google, Hugging Face, npm and temporary AWS keys): `ghp_...` stays `ghp_...`, and an Anthropic key gets `sk-ant-...`. Everything after the prefix is drawn, so the stand-in is no valid credential. It is always 20 characters long, whatever the length of the token. The provider sees the kind of the token, which is not treated as a secret. A JWT, a private key and a key with no known prefix that is not plain hex still get a stand-in that looks like an AWS access key id. Every other type gets a stand-in of its type, as before: names, e-mail addresses, SSNs, card numbers, IP addresses, passwords, and every custom type, whatever its name. A public IP address gets a public stand-in, IPv4 for IPv4 and IPv6 for IPv6, so the MCP egress check does not refuse a call for an address the caller did not send.
2. **`STRUCTURAL_TAG`:** Replaces entities with explicit, bracketed placeholders (e.g., `[EMAIL_1]`). This is ideal for legacy compliance pipelines or explicit regex auditing.
3. **`SCRUB`:** Replaces a detected value with `[REDACTED]` and does not create a rehydration mapping. It acts as a one-way redaction. 
4. **`STATELESS_CRYPTO`:** Secures data in-transit using AES-256-GCM envelope encryption directly within the payload, bypassing the need for Redis storage.
5. **`HMAC`:** Replaces a value with its type and an HMAC-SHA256 digest, so the same value always gets the same marker. One-way, like `SCRUB`. It needs `SHIELD_WATERMARK_SECRET`: with `HMAC` as the default mode, or as a role's own mode, the proxy does not start without that secret.

```mermaid
flowchart TD
    A[Client Request + Header] --> B(Check X-Shield-Masking-Mode)
    B -->|SYNTHETIC| C[John -> Michael]
    B -->|STRUCTURAL_TAG| D[John -> PERSON_1]
    B -->|SCRUB| E["John -> [REDACTED]"]
    B -->|STATELESS_CRYPTO| F[John -> enc_9f...]
    B -->|HMAC| G[John -> PERSON_5e87...]
```

The names in the diagram are replaced only when a [name model or a name service](bring-your-own-name-model.md)
is configured.

## What a real model does with stand-ins

A model can rewrite a stand-in. It may write a number in another format, a part of it, or a date in
words. From 1.18.0, the proxy recognises the whole of a phone number, card number, IBAN or e-mail address
in another format, and you get your value in that format. Before, and for a part of a value or a date in
words, a rewritten stand-in usually cannot be turned back into your value.

- In `SYNTHETIC` mode (the default) the reader then sees a realistic value that is not the real one.
- In `STRUCTURAL_TAG` mode the reader sees the tag, or the model asks for the value.

So:

- Prefer `STRUCTURAL_TAG` for chat, summaries, e-mail and translation.
- Prefer `SYNTHETIC` for agents whose tool calls must carry the values. A model keeps a realistic
  value intact in tool arguments more often than a tag.

Set the mode with `SHIELD_DEFAULT_MASKING_MODE`, or for one request with the
`X-Shield-Masking-Mode` header.

We tried this once with one real model, on ordinary tasks with invented data. In `SYNTHETIC` mode a
reply sometimes held a wrong value that looked real, because the model had rewritten the stand-in:
another format, a part of it, or a new value built from it. In `STRUCTURAL_TAG` mode a rewritten tag
still reads as a tag, so a wrong value does not pass for a real one. Another model or other tasks can
behave differently, so test with your own.

## Configuration Flags

| Header / Override | Description | Linked Guide |
| :--- | :--- | :--- |
| `X-Shield-Masking-Mode` | HTTP header to dynamically set the mode (`SYNTHETIC`, `STRUCTURAL_TAG`, `SCRUB`, `STATELESS_CRYPTO`, `HMAC`). | [View in POLICIES.md](/docs/policies) |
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
A: The header does not control which entities are detected, but the representation matters: `SYNTHETIC`, `STRUCTURAL_TAG` and `STATELESS_CRYPTO` keep the value recoverable, while `SCRUB` and `HMAC` are one-way. Use the role's `allowed_masking_modes` or `enforced_masking_mode` to stop callers from choosing a mode the role should not use.

**Q: Can I force all clients to use a specific mode and ignore the header?**
A: Yes. Set `enforced_masking_mode` for the specific role in `policies.yaml`. The resolved policy overrides the client's header.

**Q: Why use `SCRUB` if it removes context from the LLM?**
A: `SCRUB` replaces a detected value with a short marker (`[REDACTED]`) and deliberately prevents rehydration. This is useful when the LLM absolutely does not need the original context and you want to ensure the data cannot be recovered on the return path.

## Practical Effect
This feature allows an authorized caller (or centralized policy) to choose between synthetic substitution, structural tags, one-way scrubbing, one-way digests, and cryptographic masking. Entity detection logic and access control operate independently of this choice.

## Related Tests
Tests: [`tests/test_pii_engine.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_pii_engine.py), [`tests/test_audit_2026_10_crypto_guard.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_audit_2026_10_crypto_guard.py).
