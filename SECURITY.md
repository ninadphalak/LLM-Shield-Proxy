# Security Policy

## Reporting a vulnerability

**Use [GitHub private vulnerability reporting](https://github.com/ninadphalak/LLM-Shield-Proxy/security/advisories/new).**
It is enabled on this repository, the report stays private until a fix is published, and it
needs no email address from either side.

Please do not open a public issue for a vulnerability. Public issues are the right place for
everything else, including benchmark results you disagree with.

Include what you have: affected version, configuration, and the smallest reproduction you
can manage. A report without a reproduction is still worth sending.

### What to expect

This is a single-maintainer project. There is no staffed response rota and no guaranteed
turnaround. Reports are read and acknowledged; a fix timeline depends on severity and on
the maintainer's availability. If that does not meet your disclosure requirements, say so
in the report and coordinate a date rather than assuming one.

## Hearing about fixes

The proxy never checks for updates by itself. To hear about security fixes and releases that
change behaviour, see
[security announcements](https://llmshieldproxy.com/docs/security-announcements): a releases
feed with no account, GitHub release notifications, Dependabot alerts for pip installs, and an
email list.

## Supported versions

| Distribution | Version | Supported |
| :--- | :--- | :--- |
| `llm-shield-proxy` | 1.15.x | Yes |
| `llm-shield-proxy` | < 1.15 | No |
| `pii-leak-benchmark` | 0.9.x | Yes |
| `pii-leak-benchmark` | < 0.9 | No |

Only the latest minor line of each distribution receives security fixes, and only its latest
patch release carries them. Fixes are not backported to older minor lines, and there are no
long-term support branches. If you run 1.14.x or older, upgrade to 1.15.x. The
[1.15.0 release notes](https://llmshieldproxy.com/docs/releases/1.15.0) list each behaviour
change and the setting that restores the old behaviour, where there is one. If you run 1.13.x or
older, the [upgrade page](https://llmshieldproxy.com/docs/upgrading) says what to read for each
release in between.

[`STABILITY.md`](STABILITY.md) says that Supported features change behaviour only in a minor
release and never in a patch release. A patch release of your line therefore does not change
the behaviour of a Supported feature.

## Scope

This repository ships two things, and a report should say which one it is about.

**`llm-shield-proxy`** is a privacy gateway that sits in a request path. In scope: bypasses
of the redaction pipeline, SSRF and DNS-rebinding defeats in the egress guard, RBAC and
policy bypass, audit-chain forgery or sequence manipulation, PII reaching logs, traces or
exception paths, and any fail-open behaviour in a control documented as fail-closed.

**`pii-leak-benchmark`** is a measuring instrument. In scope, and treated as seriously as a
proxy bug: **anything that makes the harness report a target as safer than it is.** Every
inspector defect found in this project so far has flattered the target, so a false pass is
the failure mode that matters most here. Missed leak detection, capture-server attribution
errors, and decoding or normalisation gaps all count.

### Out of scope

- Findings against a deployment you do not operate or have permission to test.
- Missing detections that are a stated limitation. The proxy makes no completeness claim
  for detection on unlabelled traffic; see [`LIMITATIONS.md`](LIMITATIONS.md).
- Absence of a control the documentation already says is absent. Tamper-evident audit
  logging is not WORM without
  [immutable retention](website/docs/immutable-retention.md), and this is documented, not
  a defect.
- Benchmark results you consider unfair or wrong. Those are a public discussion, not a
  vulnerability - open an issue.

## Security model at a glance

For a security review, start here:

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): data flow, where data lives, every outbound
  connection, trust boundaries, what is in and out of scope, and a hardening checklist.
- [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md): how the proxy supports HIPAA, GDPR and SOC 2,
  including a HIPAA Safe Harbor identifier coverage table.
- [`LIMITATIONS.md`](LIMITATIONS.md): the authoritative boundary statement.

In short:

| Property | Status |
| :--- | :--- |
| Hosting | Self-hosted only. No vendor service, no account, no telemetry or update check by default. |
| Prompt and reply storage | None. Bodies exist in process memory for the length of a request. |
| Value mapping | In memory with a TTL (default 3,600 s), or Redis if configured. None with `STATELESS_CRYPTO` or `SCRUB`. |
| Outbound connections | Only to destinations the operator configures (the LLM provider, and optionally Redis, Vault, OPA, telemetry). |
| Custom regex | Compiled with `google-re2` (linear time); refused if RE2 is not installed. |
| Name detection | Local ONNX model, operator-supplied; off without one. Nothing is downloaded. |
| Audit | SHA-256 hash-chained, Ed25519-signed; holds categories and decisions, not values. |
| Detection completeness | Not claimed. Values the detectors miss reach the provider. |
| Certifications | None. The proxy supports compliance programs; it does not certify them. |

## Related

This file is the vulnerability *disclosure policy*. For the threat model, the OWASP LLM
mapping, and what each control does, see
[`website/docs/security.md`](website/docs/security.md), which is a different document with
a different purpose.

To plan a penetration test of a deployment (what is in scope, how to set up a test
deployment, how to run the fuzz suite, and the known limits), see
[`website/docs/pentest-scope.md`](website/docs/pentest-scope.md).
