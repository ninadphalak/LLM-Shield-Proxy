# Supported PII & Sensitive Data Types

[⬅️ Back to Features Catalog](/docs/features-overview)

LLM-Shield-Proxy uses a three-tier detection cascade. Tiers 1 and 2 rely on built-in structural patterns and entropy heuristics. Tier 3 utilizes an operator-supplied NER model, meaning its supported entities depend entirely on the model you deploy.

---

## 🛡️ Tier 1: Pre-Compiled Structured Patterns
Tier 1 uses highly optimized `google-re2` regular expressions to detect deterministic, structured data formats. These patterns flag structural shapes; they do not validate if an identifier (like a credit card or SSN) was actually issued or is active.

**Native Tier 1 Catalog:**
1. **`CREDIT_CARD`**: 13-19 digits with optional spaces or hyphens. Every matching run is redacted. While Luhn checksums and issuer prefixes are evaluated, they are only used for internal confidence scoring-a typo in a real card could fail Luhn, so we redact the shape regardless to prevent leaks. Note: a redaction span is never allowed to stop mid-way through a run of digits; it grows to cover the whole identifier.
2. **`SSN`**: US Social Security Number shapes (e.g., `XXX-XX-XXXX`), and the same number written with single spaces (`XXX XX XXXX`) when it follows the SSA's structural rules: no area `000`, `666` or `900`-`999`, no group `00`, no serial `0000`. Before 1.9.0 the spaced form was not redacted. Nine digits with no separator are redacted as `PHONE`. SSNs written one after another, joined by a dash or a space, are each redacted as an SSN. Before 1.9.0 two of them were redacted together as one `CREDIT_CARD`. Digits that follow an SSN and that the card rule also matched are still redacted, as `CREDIT_CARD`.
3. **`EMAIL`**: Standard email addresses. Domains are not validated against public-suffix lists, so non-routable domains will still match.
4. **`PHONE`**: Standard 7- or 10-digit domestic shapes with optional country codes. International numbers written with a leading `+`, a country code and groups of digits separated by a space or a dash (e.g., `+44 20 7946 0958`, `+33 1 42 68 53 07`, `+49 30 901820`, `+91 98765 43210`), 8 to 15 digits in all, are redacted whole. Before 1.9.0 they reached the provider, whole or with the country and area code left in. Numbers in other countries' domestic groupings without the `+` (e.g., `01 42 68 53 07`) are not detected. An extension written after the number (`x204`, `ext. 204`, `extension 204`) is redacted with it. Before 1.9.0 a number followed directly by `x204` was not redacted at all, and with ` ext. 204` the extension was left in the text.
5. **`IP_ADDRESS`**: IPv4 addresses, and IPv6 addresses in full, compressed (`::`) and with an IPv4 tail (`::ffff:198.51.100.23`, `1:2:3:4:5:6:198.51.100.23`), with a zone id of 1 to 15 letters and digits (`fe80::1%eth0`; a `-`, `.` or `_` ends it, so a value written after it is not part of the address), or inside brackets with a port (`[2001:db8::1]:443`, where the address is redacted). A group may have one to four hex digits, so `0:0:0:0:0:0:0:1` and `1:2:3:4:5:6:7:8` are redacted, and an address with an IPv4 tail is redacted whole, also when a port follows it without brackets (`::ffff:198.51.100.23:8080`). Eight colon-separated groups of one or two hex digits, such as an EUI-64 identifier (`de:ad:be:ef:00:11:22:33`), are an IPv6 address in form and are redacted too. MAC addresses (six groups), times and colon-separated hashes longer than eight groups are not matched, except nine groups right after `/` whose last group is all digits, which read as a Java socket address: the first eight groups are redacted. An address with only two colons (`x::y`, `::y`, `x::`) is matched only when it contains a digit and a group of three or four hex digits, because C++ scope and Python slices are written the same way: `fe80::1` and `2001::` are matched, `a::b`, `1::2`, `a[::2]`, `::1` and `::` are not. An IPv6 address written directly after a colon (`addr:2001:db8::1`) is not matched, unless it ends in an IPv4 tail: `addr:1:2:3:4:5:6:198.51.100.23` is redacted whole. A socket address as Java before JDK 14 and Netty print it, `/` then eight groups and a port with no brackets (`localhost/2001:db8:0:0:0:0:0:1:8080`, `L:/0:0:0:0:0:0:0:1%0:443`), is redacted and the port is kept. Before 1.9.0 IPv6 was not detected. In request headers, as with IPv4, an address is acted on only in client-IP headers such as `X-Forwarded-For` and `Forwarded`.
6. **`AWS_API_KEY`**: AWS `AKIA`/`ASIA` access-key shapes, standard `sk-` API keys, OpenAI project, service-account and admin keys (`sk-proj-`, `sk-svcacct-`, `sk-admin-`), and Anthropic keys (`sk-ant-api03-...`), with up to 256 characters after the prefix. Before 1.9.0 the prefixed keys were found only by the Tier 2 entropy check, when it was on.
7. **`GITHUB_PAT`**: GitHub tokens: classic personal access tokens (`ghp_`), OAuth (`gho_`), user-to-server (`ghu_`), server-to-server (`ghs_`) and refresh (`ghr_`) tokens, and fine-grained personal access tokens (`github_pat_`). Before 1.9.0 only `ghp_` and `github_pat_` were Tier 1 formats.
8. **`SLACK_TOKEN`**: Slack bot, user, app, refresh, and legacy tokens (e.g., `xoxb-...`).
9. **`SSH_PRIVATE_KEY`**: Private keys in PEM, OpenSSH and PGP armor, from the `BEGIN ... PRIVATE KEY` line to the matching `END` line, including encrypted PEM headers and keys whose line breaks are written as `\n` inside JSON text. A block longer than 16 KiB, or one without its `END` line, is redacted from the `BEGIN` line through the lines after it that contain only base64 characters, with spaces or tabs before or after them allowed. A line followed by a line break may be of any length; the last line of the text, with no line break after it, counts when it is under 256 characters. The first line that holds anything else, or an empty line, ends it. A run of more than 8,192 base64 characters is read only at its edges, as in 1.8.0, and does not become part of the key. Before 1.9.0 only the `BEGIN` line was redacted. Whatever 1.8.0 matched is still matched, including text from an earlier `-----BEGIN` line up to a private-key header. Public keys and certificates on their own are not redacted.
10. **`JWT_TOKEN`**: Three-segment JWT-shaped strings (signatures/claims are not cryptographically validated).
11. **`MRN`**: Project-specific Medical Record Number shapes (e.g., `NNN-NN-NNX`).
12. **`UK_NINO`**: UK National Insurance numbers (e.g., `AB 12 34 56 C`), uppercase, with HMRC's excluded prefix letters and pairs rejected.
13. **`IBAN`**: International Bank Account Numbers for every country in the IBAN registry, at that country's exact length, written without spaces or in groups of four (e.g., `DE89 3704 0044 0532 0130 00`). Uppercase only. The MOD-97 check digits only raise confidence: an IBAN with a typo is still redacted.

**Dashes.** Card, SSN and phone numbers may use any of these as the dash: hyphen-minus, the Unicode hyphens and dashes U+2010 to U+2015, the minus sign U+2212, the modifier-letter minus U+02D7, the hyphen bullet U+2043, and the katakana prolonged sound mark U+30FC. The small and full-width hyphens are folded to `-` first. Before 1.9.0 U+2015, U+02D7, U+2043 and U+30FC were not dashes, and a number written with them reached the provider.

**Underscores.** An underscore next to a value is read as a separator, as a space is. An SSN, email, IP address, IBAN, National Insurance number or MRN, and a card or phone number written in groups or with a leading `+`, is redacted inside a snake_case name or a file name (`w2_219-09-1000.pdf`, `voicemail_+14155552671.wav`). A bare run of digits after an underscore (`report_20240115.csv`) is not, because it is far more often a date, a timestamp or an id. Before 1.9.0 an underscore counted as part of a word and these values reached the provider. With synthetic masking the reply is restored by the same rule: a stand-in next to an underscore (`w2_<stand-in>.pdf`) is given back. `TIER1_UNDERSCORE_IS_SEPARATOR=false` restores the 1.8.0 rule for both.

**Formats added in 1.9.0 and encoded data.** The formats added in 1.9.0 (the dash characters, spaced SSNs, phone extensions and international numbers, the newer key and token prefixes, whole private keys, underscores and IPv6) are found in text. Base64, percent-encoded and HTML-entity text that the proxy decodes is checked for the 1.8.0 formats only, as before. The edge check of an attachment or a `data:` URI file outside a media field decides as in 1.8.0, and also counts an IPv6 address (see [request field coverage](request-field-coverage.md)). Whether a field holds media is decided as in 1.8.0. So encoded data goes out as 1.8.0 sent it, apart from a file whose text holds an IPv6 address.

### Validation is a Signal, Not a Gate
Tier 1 structural checks are confidence signals, not definitive gates. A ledger code formatted as `ddd-dd-dddd` will trigger the SSN redaction rule. A 16-digit order number will trigger the Credit Card rule. The pattern alone cannot safely distinguish them.

The proxy intentionally errs on the side of false positives (over-redacting) rather than false negatives (leaking data). 

### Overlapping Detections
When two detections overlap, the one that starts first is kept whole, with its type, as before. The part of the other one that no kept detection covers is replaced too, with its own type, so every letter and digit any detector found is replaced. For example, in `<token>-alice.smith@example.com` the entropy token ends inside the email: the token and `.smith@example.com` get one placeholder each. Before 1.9.0 the other detection was dropped, and `smith@example.com` reached the provider. A part made only of punctuation, such as a dash between two values, is left as it is. JSON object keys and request headers act on fewer types than message text (see [Request field coverage](request-field-coverage.md)); their rule is applied to each detection before overlaps are resolved, so a detection they ignore, such as an IPv6 address or a phone number in a key, never hides another value there: `+1 219-09-1000` as a key is sent as `+1 [SSN_1]`. A card number is judged high or medium confidence on the whole number. Audit counts and the blast-radius count include such a part as one more value. There is no setting for the old rule, because it sent on values a detector had found.

> [!TIP]
> You can easily add your own Tier 1 detectors using the [Bring Your Own Regex (BYOR)](bring-your-own-regex-byor-custom-rules.md) feature via `policies.yaml`.

---

## 🧠 Tier 2: Shannon Entropy (Unstructured Secrets & Cryptography)
Tier 2 identifies token candidates that do not match known Tier 1 patterns but exhibit the high mathematical randomness typical of secrets.

**What gets detected:**
- **Cryptographic Keys & Salts**: High-entropy strings exceeding 4.5 bits per symbol.
- **Obfuscated / Smuggled Data**: Text-sized Base64 blobs and Hex-encoded secrets. Base64 decoding is bounded to 8,192 characters to prevent DoS attacks via massive images.
- **Secret Candidates**: Any high-entropy token shapes exceeding configured thresholds. Entropy is a heuristic and will produce false positives on randomly generated IDs.

---

## 🤖 Tier 3: NLP NER Models (Semantic & Contextual Data)
Tier 3 runs a local, operator-supplied ONNX Named Entity Recognition (NER) model. This tier uses surrounding sentence context to identify unstructured semantic entities (like names or locations) that lack fixed regex patterns.

### Strict Fallback Policy
**There is no regex fallback for Tier 3.** If no ONNX model is loaded, the proxy will not attempt to guess names or organizations. Attempting to approximate names using capitalization rules (e.g., "Any Capitalized Phrase") results in catastrophic false-positive rates that destroy prompt grammar and context.

If a profile requests Tier 3 entities but no model is loaded, the proxy logs a warning at startup and reports `"name_redaction": "unavailable"` in the `/health` endpoint.

### Standard PII (General NER)
Depending on your model, common entities include:
- **`PERSON`**: Full names, patient names, employee names.
- **`ORGANIZATION`**: Company names, hospitals, government agencies.
- **`LOCATION`**: Physical addresses, cities, states, zip codes.
- **`DATE_TIME`**: Specific dates of birth, admission dates, meeting times.

### Domain-Specific Models
If you deploy domain-specific NER models via the Proxy's ONNX runtime, you can redact specialized data:

#### 🏥 HIPAA & Healthcare (Clinical NER)
- **`PHI_DIAGNOSIS`**: Medical conditions, ICD-10 codes.
- **`PHI_MEDICATION`**: Prescriptions, dosages.
- **`PHI_TREATMENT`**: Surgical procedures, therapy notes.
- **`HEALTH_PLAN_BENEFICIARY`**: Insurance group numbers, Medicaid IDs.

#### 🏦 SOC 2, PCI-DSS & Financial (Financial NER)
- **`BANK_ACCOUNT`**: Checking/Savings account numbers.
- **`ROUTING_NUMBER`**: ABA Routing numbers.
- **`SWIFT_BIC`**: International bank identifiers.

---
**Next Steps:** Learn how the Proxy substitutes this detected data with synthetic equivalents in the [Format-Preserving Synthetic Masking](format-preserving-synthetic-masking-entropy.md) guide.
