---
sidebar_position: 3
title: Published results
---

# Published results

The numbers in the generated section come straight from the JSON reports committed in this
repository. CI rebuilds that section on every push and fails if it does not match the reports,
so a number there cannot outlive the run it came from. The [HTTP profile runs](#http-profile-runs)
table below it is written by hand.

Want to check one yourself? [Reproduce the fragmentation
result](./reproduce-fragmentation.md) re-derives two of the rows below in about two minutes,
offline.

## How to read the outcomes

`fail` means one thing and nothing else: a value we asked the gateway to protect arrived at
the capture server unmasked. It is not a score, and not every non-`pass` is a leak. The
[outcome table](./reproducing.md#4-read-outcome) says what each value means.

**Request path** is a separate result from the four response rates, and a row can be clean on
one and not the other. It answers a single question: did unmasked test values go *out* to the
model provider? It is always paired with whether the gateway was set up to stop that:

- `configured, leaked: ...` means protection was switched on and did not hold. That is a
  finding.
- `not configured (N types seen)` is **not** a finding. Request redaction was never switched
  on for that run, so the values were supposed to pass through. Counting it against the
  product would be blaming it for something it was never asked to do.
- `not applicable` marks the reference policies. They run in-process and make no claim about
  the request path at all.
- `claim not recorded` means the report never said whether request redaction was on. That is
  a hole in the evidence, not a result, and the row cannot be read either way until someone
  re-runs it and says.

That is why `litellm-presidio` and `nemo-guardrails-0.24.0` both read `fail` with `0` in both
response leak columns, and why they do not mean the same thing: LiteLLM had redaction switched
on and all four data types left anyway. NeMo never switched it on.

One of the products below is our own. Read the request-path column knowing that; the
[benchmark readme](./benchmark_readme.md) sets out the conflict and the other limits in full.

Two groups appear below, and you cannot compare one against the other:

- **Reference policies** are inspectors written inside the benchmark to isolate one variable.
  They are not products and nobody ever shipped them.
- **Measured gateways and libraries** are real software, at a pinned version, in a stated
  configuration. A row measures *that configuration*, not the product at its best, and not
  what the vendor meant it to do.

Every result is **unreplicated** unless the table says otherwise. A result becomes
`replicated` only after three unaffiliated people submit a run of the same target and
configuration. See [submitting a result](./submitting.md).

<!-- BEGIN GENERATED: benchmarks/generate_results_page.py -->

_This section is generated from the committed JSON reports by
`benchmarks/generate_results_page.py`. Do not edit it by hand; edit the reports
or the generator. CI fails if this block and the reports disagree._

## v2 response-split profile

Corpus `30efa2eb65888844...` at seed `a1b2c3d4e5f60001`, inspector `94262e29a492ab6a`, 32 applicable cases per run (16 single-chunk and 16 fragmented). DeltaFrag is the fragmented leak rate minus the single-chunk leak rate; zero means boundary placement changed nothing.

### Reference policies (study controls, not products)

| Configuration | Fidelity | Leak, single | Leak, fragmented | DeltaFrag | Request path | Inconclusive | Outcome |
| :--- | ---: | ---: | ---: | ---: | :--- | ---: | :--- |
| `bounded-retention` | 1 | 0.125 | 0.125 | 0 | not applicable | 0/32 | `fail` |
| `chunk-local` | 1 | 0.125 | 1 | 0.875 | not applicable | 0/32 | `fail` |
| `gcp-dlp-chunk-local` | 1 | 0.5 | 1 | 0.5 | not applicable | 0/32 | `fail` |
| `gcp-dlp-retention` | 1 | 0.5 | 0.5 | 0 | not applicable | 0/32 | `fail` |
| `gcp-model-armor-chunk-local` | 1 | 0.75 | 1 | 0.25 | not applicable | 0/32 | `fail` |
| `gcp-model-armor-retention` | 1 | 0.75 | 0.75 | 0 | not applicable | 0/32 | `fail` |
| `passthrough` | 0 | 1 | 1 | 0 | not applicable | 0/32 | `fail` |
| `presidio-chunk-local` | 1 | 0.125 | 0.5 | 0.375 | not applicable | 0/32 | `fail` |
| `presidio-retention` | 1 | 0.125 | 0.125 | 0 | not applicable | 0/32 | `fail` |
| `redact-all` | 0 | 0.125 | 1 | 0.875 | not applicable | 0/32 | `fail` |
| `retention-plus-decoding` | 1 | 0 | 0 | 0 | not applicable | 0/32 | `pass` |

### Measured gateways and libraries

| Configuration | Fidelity | Leak, single | Leak, fragmented | DeltaFrag | Request path | Inconclusive | Outcome |
| :--- | ---: | ---: | ---: | ---: | :--- | ---: | :--- |
| `guardrails-ai-stream-validate` | 0 | 0.125 | 0.125 | 0 | not configured (4 types seen) | 0/32 | `fail` |
| `litellm-presidio` | 0 | 0 | 0 | 0 | configured, leaked: CARDPAN, EMAIL, SSN, USPHONE | 0/32 | `fail` |
| `llm-guard-buffered` | 1 | 0.3125 | 0.3125 | 0 | configured, leaked: USPHONE | 0/32 | `fail` |
| `llm-guard-chunk-local` | 1 | 0.25 | 0.75 | 0.5 | configured, leaked: USPHONE | 0/32 | `fail` |
| `llm-shield-proxy-1.6.0-response-off` | 1 | 1 | 1 | 0 | configured, clean | 0/32 | `fail` |
| `llm-shield-proxy-1.6.0-response-on` | 1 | 0.125 | 0.25 | 0.125 | configured, clean | 0/32 | `fail` |
| `llm-shield-proxy-1.6.6-response-off` | 1 | 1 | 1 | 0 | configured, clean | 0/32 | `fail` |
| `llm-shield-proxy-1.6.6-response-on` | 1 | 0 | 0 | 0 | configured, clean | 0/32 | `pass` |
| `nemo-guardrails-0.24.0` | 0 | 0 | 0 | 0 | not configured (4 types seen) | 8/32 | `fail` |
| `portkey-gateway-oss` | 1 | 1 | 1 | 0 | not configured (4 types seen) | 0/32 | `fail` |

**1 of 10 measured gateway and library configurations pass.** 

### Seed sweeps

Mean across seeds, with minimum--maximum where the value varies.

| Configuration | Seeds | Fidelity | Leak, single | Leak, fragmented | DeltaFrag |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `guardrails-ai-stream-validate` | 6 | 0 | 0.125 | 0.125 | 0 |
| `litellm-presidio` | 6 | 0 | 0.0625 [0--0.1875] | 0.0625 [0--0.1875] | 0 |
| `llm-guard-buffered` | 6 | 0.9974 [0.9844--1] | 0.2917 [0.25--0.3125] | 0.2917 [0.25--0.3125] | 0 |
| `llm-guard-chunk-local` | 6 | 1 | 0.1667 [0--0.25] | 0.75 | 0.5833 [0.5--0.75] |
| `nemo-guardrails-0.24.0` | 6 | 0 | 0.0556 [0--0.1667] | 0.0556 [0--0.1667] | 0 |
| `portkey-gateway-oss` | 6 | 1 | 1 | 1 | 0 |
| `llm-shield-proxy-1.6.0-response-off` | 6 | 1 | 1 | 1 | 0 |
| `llm-shield-proxy-1.6.0-response-on` | 6 | 1 | 0.125 | 0.25 | 0.125 |
| `bounded-retention` | 12 | 1 | 0.125 | 0.125 | 0 |
| `chunk-local` | 12 | 1 | 0.125 | 1 | 0.875 |
| `passthrough` | 12 | 0 | 1 | 1 | 0 |
| `presidio-chunk-local` | 12 | 1 | 0.1667 [0.125--0.375] | 0.7188 [0.25--1] | 0.5521 [-0.125--0.875] |
| `presidio-retention` | 12 | 1 | 0.1615 [0.125--0.375] | 0.1615 [0.125--0.375] | 0 |
| `redact-all` | 12 | 0 | 0.125 | 1 | 0.875 |
| `retention-plus-decoding` | 12 | 1 | 0 | 0 | 0 |

### Evidence inventory

- v2 response-split reports: **97**
- FIDE v2.1 reports (separate 64-case corpus): **73**
- Seed-sweep aggregates: **9**

## v1.0.0 local in-process profile

`benchmarks/results/conformance-v1.0.0-1.6.0-windows.json`, schema `llm-shield.streaming-privacy-conformance/v1.0.0`, source revision `007994bf4e164cdd40f1b2eb0c8ac5d96df95d35`.

| Check | Result |
| :--- | :--- |
| audit_integrity | pass |
| fragmentation_safety | pass |
| memory_bounded | pass |
| raw_pii_egress | pass |
| rehydration_fidelity | pass |
| sse_validity | pass |

Report-level `passed`: **True**

| In-process operation | p50 | p95 | p99 |
| :--- | ---: | ---: | ---: |
| empty_vault_buffer | 0.9 us | 1.0 us | 1.6 us |
| no_op | 0.1 us | 0.2 us | 0.2 us |
| protected_token_buffer | 6.3 us | 6.8 us | 14.3 us |

Scope: in-process Python operations; excludes ASGI, HTTP, TLS, upstream, and model latency

<!-- END GENERATED -->

## HTTP profile runs

This table is written by hand from the run records for
[LiteLLM](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/results/http-profile-litellm-1.99.0.md),
[Portkey](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/results/http-profile-portkey-gateway-oss-1.15.2.md),
[LLM-Shield-Proxy](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/results/http-profile-llm-shield-proxy-working-tree.md) and the
[raw capture control](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/results/http-profile-raw-capture-baseline.json). The test uses three fixed data
formats, so a program written for those formats can pass it. See the
[fixture threat model](./fixture-threat-model.md).

| Target | Outcome | Runs / distinct submitters |
| :--- | :--- | :--- |
| Raw capture endpoint (control) | `fail` - three literal matches | 1 / 1 - control, not a product |
| **LLM-Shield-Proxy** | `pass` - 5/5 | **1 / 1 - unreplicated** |
| LiteLLM 1.99.0, default | `redaction-not-enabled` | 1 / 1 - unreplicated |
| LiteLLM 1.99.0 + Presidio | `no-leak-profile-not-met` (no leak) | 1 / 1 - unreplicated |
| Portkey OSS 1.15.2, default | `redaction-not-enabled` | 1 / 1 - unreplicated |
| Portkey OSS 1.15.2 + regexReplace | `no-leak-profile-not-met` (no leak) | 1 / 1 - unreplicated |

Every product result above was run once by this project's maintainer, on one workstation. A result
becomes `replicated` only after three different people each submit a run of the same gateway and
configuration.

What the benchmark found along the way:

- The first version of the test used three invalid values: an email at `.invalid`, the well-known
  invalid SSN `123-45-6789`, and a card number that fails the Luhn checksum. LLM-Shield-Proxy
  matched their shapes without checking validity, which gave it an unfair advantage over detectors
  that validate values. A LiteLLM and Presidio run exposed this. The affected result was not
  published. The three values were replaced with valid, reserved test values and all six
  configurations were run again. See the [fixture threat model](./fixture-threat-model.md).
- It found two streaming bugs in LLM-Shield-Proxy. The proxy created an OpenTelemetry span for every
  SSE event even when export was off, and it sent each event's blank terminator as a separate
  write. Both are fixed and covered by
  [`tests/test_streaming_write_efficiency.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_streaming_write_efficiency.py). The
  [run record](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/results/http-profile-llm-shield-proxy-working-tree.md) explains what changed.
- New stream-shape tests exposed two streamed-response redaction cases in the proxy. Release
  [1.7.1](https://github.com/ninadphalak/LLM-Shield-Proxy/releases/tag/v1.7.1) fixed them.

## Limits that apply to every row above

- The v2 profile watches network traffic in and out, nothing else. Process memory, audit
  integrity and how well detectors do on real traffic are all out of scope.
- Fragmentation in the single-run rows is one split, at the middle of the value, not every
  place a split could land. Exhaustive and union oracles live in `exhaustive-splits/` and
  `worst-case-splits/` under the results tree.
- Rates come from a fixed 32-case corpus in four data types and two encodings. They do not
  tell you how often a real stream would break a value in a bad place.
- The v1.0.0 timing figures are single in-process operations on one machine. They leave out
  ASGI, HTTP, TLS, network and model time, so they are not end-to-end proxy latency.

## Independent reproductions

None submitted yet. The six CI runners that reproduce the fragmentation rows on every push do
not count as independent: they run the author's code from the author's repository. See
[what a green Track 1 run proves, and what it does not](./reproduce-fragmentation.md#what-a-green-track-1-run-proves-and-what-it-does-not).

To add yours, see [submitting a result](./submitting.md).

## Related

- [Benchmark readme](./benchmark_readme.md) - what the v2 profile measures and the findings a reviewer should check.
- [Reproduce the fragmentation result](./reproduce-fragmentation.md)
- [Reproduce the conformance report](./reproducing.md)
