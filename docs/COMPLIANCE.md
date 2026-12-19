# Compliance guide: HIPAA, GDPR and SOC 2

LLM-Shield-Proxy is a technical control. It can help an organization meet parts of HIPAA,
GDPR and SOC 2, and it can produce evidence for an auditor. **It does not make an
organization, a deployment or a product compliant, and it is not certified under any of
these frameworks.** Legal, contractual and organizational duties stay with you.

Version covered: 1.12.x. For architecture and trust boundaries see
[`ARCHITECTURE.md`](ARCHITECTURE.md); for every known limit see
[`LIMITATIONS.md`](../LIMITATIONS.md).

How to describe it accurately:

- Accurate: "We use LLM-Shield-Proxy to replace detected personal data before prompts leave
  our network, and as a source of audit evidence for our SOC 2 program."
- Not accurate: "Our LLM use is HIPAA compliant because we use LLM-Shield-Proxy."

## What the proxy detects

| Tier | Types | Notes |
| :--- | :--- | :--- |
| 1, patterns | `EMAIL`, `PHONE`, `SSN`, `MRN`, `CREDIT_CARD`, `IBAN`, `UK_NINO`, `IP_ADDRESS` (v4 and v6), `PASSWORD` (inside a URL only), `LONG_DIGIT_RUN`, `AWS_API_KEY`, `GITHUB_PAT`, `SLACK_TOKEN`, `JWT_TOKEN`, `SSH_PRIVATE_KEY` | Bounded repetition in every built-in pattern; operator patterns compiled with RE2 |
| 2, entropy | `SECRET_KEY` | High-entropy tokens such as API keys |
| 3, ONNX NER | `PERSON` | Only with an operator-supplied model (`ONNX_MODEL_PATH`); otherwise names are not detected |
| Custom | Anything you define | `CUSTOM_REGEX_PATH`, RE2 only |

Not detected by default: dates, street addresses, cities, ZIP codes, organization names,
vehicle and device identifiers, licence numbers, URLs as such, images and other binary
content. Add custom patterns or keep that data out of prompts.

## HIPAA

The proxy supports the technical safeguards of the Security Rule. It does not decide whether
data is de-identified, and it does not replace a Business Associate Agreement with your LLM
provider.

### Security Rule technical safeguards (45 CFR 164.312)

| Safeguard | How the proxy helps | Your responsibility |
| :--- | :--- | :--- |
| Access control, 164.312(a) | Virtual keys, JWT/DPoP identity, role policies, MCP tool allowlists | Identity lifecycle, least privilege, emergency access |
| Audit controls, 164.312(b) | Hash-chained, Ed25519-signed audit records of security decisions | `AUDIT_DURABILITY=durable` or `required`, WORM retention, review |
| Integrity, 164.312(c) | Signed audit chain detects changes within a supplied chain | External anchoring to detect deleted tails |
| Authentication, 164.312(d) | JWT, DPoP (RFC 9449) with replay cache, mTLS | Key custody and rotation |
| Transmission security, 164.312(e) | Inbound TLS/mTLS, outbound certificate verification and client certs; detected values replaced before egress | Network routing so traffic cannot bypass the proxy |

### Safe Harbor de-identification (164.514(b)(2))

Safe Harbor requires removing all 18 identifier types and having no actual knowledge that
the rest could identify a person. The proxy covers some types and not others, so **the proxy
alone does not achieve Safe Harbor.** Use it as one layer, and decide whether you need a BAA
with the provider.

| # | Safe Harbor identifier | Proxy coverage |
| :--- | :--- | :--- |
| 1 | Names | Only with a loaded ONNX NER model (`PERSON`) |
| 2 | Geographic subdivisions smaller than a state | Not detected |
| 3 | Dates (except year) and ages over 89 | Not detected |
| 4 | Telephone numbers | `PHONE` |
| 5 | Fax numbers | `PHONE` (same formats) |
| 6 | Email addresses | `EMAIL` |
| 7 | Social Security numbers | `SSN` |
| 8 | Medical record numbers | `MRN` (recognized formats) |
| 9 | Health plan beneficiary numbers | Partial, `LONG_DIGIT_RUN`; add custom patterns |
| 10 | Account numbers | Partial, `CREDIT_CARD`, `IBAN`, `LONG_DIGIT_RUN` |
| 11 | Certificate or licence numbers | Not detected by default; custom patterns |
| 12 | Vehicle identifiers and serial numbers | Not detected by default; custom patterns |
| 13 | Device identifiers and serial numbers | Not detected by default; custom patterns |
| 14 | Web URLs | Not detected as a type; identifiers inside a URL are |
| 15 | IP addresses | `IP_ADDRESS` |
| 16 | Biometric identifiers | Not detected |
| 17 | Full-face photographs and comparable images | Not inspected (no pixel inspection) |
| 18 | Any other unique identifying number or code | Custom patterns only |

## GDPR

The proxy can support data minimization and security of processing. It does not establish
lawful basis, handle data-subject requests, set retention, or decide whether data sent to a
provider is anonymous or only pseudonymous. Replaced values that can be restored by the proxy
are pseudonymized, not anonymized.

| Article | How the proxy helps | Your responsibility |
| :--- | :--- | :--- |
| 5(1)(c) Data minimization | Detected values replaced before the provider sees them | Decide what goes into prompts at all |
| 5(1)(e) Storage limitation | No prompt store; vault TTL (`SESSION_TTL_SECONDS`, default 3,600 s); `STATELESS_CRYPTO` and `SCRUB` keep no mapping | Retention policy for logs, Redis, backups |
| 25 Data protection by design and default | Redaction on by default, empty MCP allowlist denies all tools | Configuration review and testing |
| 28 Processors | Self-hosted, so the proxy vendor is not a processor of your data | DPA with your LLM provider |
| 30 Records of processing | Audit metadata (categories, decisions, no values) | Your RoPA |
| 32 Security of processing | TLS/mTLS, identity, SSRF guard, signed audit | Risk assessment, host security, key custody |
| 44-49 International transfers | Reduces identifiable data sent to a provider outside the EEA | Transfer mechanism (SCCs, adequacy) and TIA |
| 17 Erasure | Vault entries expire; no prompt store to search | Erasure across every other system |

## SOC 2 (Trust Services Criteria)

| Criterion | How the proxy helps | Evidence it can produce |
| :--- | :--- | :--- |
| CC6.1 Logical access | Virtual-key roles, OPA/Vault/local policy resolvers | Audit records of allow/deny decisions |
| CC6.6 Boundary protection | Replacement before egress; SSRF and DNS-rebinding checks on tool URLs | Conformance harness results for your deployment |
| CC6.7 Transmission | TLS/mTLS inbound and outbound | Configuration |
| CC6.8 Malicious software and unauthorized changes | Signed release provenance, startup self-checks | Release attestations |
| CC7.2 Monitoring | Prometheus metrics, OpenTelemetry traces, audit stream | Metrics and audit exports |
| CC7.3 Incident evaluation | Canary tripwire, agent-loop breaker (research-grade signals) | Audit events |
| CC8.1 Change management | Versioned releases; behaviour changes only in minor releases ([`STABILITY.md`](../STABILITY.md)) | Release notes |
| C1.1 / P-series Confidentiality and privacy | Detected values replaced; audit holds no values | OSCAL 1.2 assessment-results export |

OSCAL exports record observations. They do not prove a control is designed or operating
effectively.

## Audit evidence settings for regulated use

```bash
AUDIT_DURABILITY=durable          # or "required" to fail the request if a record cannot be written
AUDIT_DURABLE_PATH=/var/log/llm-shield/audit.jsonl
SHIELD_DEFAULT_MASKING_MODE=STATELESS_CRYPTO   # no value mapping held; needs SHIELD_ENCRYPTION_KEY
FIPS_STRICT_MODE=true             # stop startup if the SHA-256 / AES-GCM known-answer tests fail
```

Ship the JSONL to WORM storage (for example S3 Object Lock) and anchor the chain externally.
The default `best_effort` mode can drop records under load. Known-answer tests are not FIPS
140-3 module validation.

## Before production

1. Run the `pii-leak-benchmark` harness against your own deployment and representative data.
2. Measure false negatives on your languages and record formats, and add custom patterns.
3. Load and evaluate an ONNX NER model if names are in scope.
4. Confirm that application hosts cannot reach the provider directly.
5. Get legal and privacy review of the full data flow, including the provider contract.
