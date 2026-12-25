---
sidebar_position: 3
title: Published results
---

# Published results

Every number here comes straight from the JSON reports committed in this repository. Nothing
is typed by hand. CI rebuilds this page on every push and fails if it does not match the
reports, so a number here cannot outlive the run it came from.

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

A value can also leave in one field and be masked in another, and that is the usual case here. The
table [Where in the request](#where-in-the-request) says which field for each configuration. Read it
before the request path column: most of these tools mask chat messages and leave a tool description
or a field they do not know alone.

How a row is made, which version and settings it uses and how to correct one is on
[how rows are made](./how-rows-are-made.md).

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
| `guardrails-ai-0.11.0-detect-pii` | 0 | 0.0625 | 0.0625 | 0 | configured, leaked: CARDPAN, EMAIL, SSN, USPHONE | 0/32 | `fail` |
| `litellm-1.115.0-presidio-request-only` | 1 | 0.75 | 0.75 | 0 | configured, leaked: CARDPAN, EMAIL, SSN, USPHONE | 0/32 | `fail` |
| `litellm-1.115.0-presidio-tool-descriptions` | 0 | 0 | 0 | 0 | configured, leaked: CARDPAN, EMAIL, SSN, USPHONE | 0/32 | `fail` |
| `litellm-1.115.0-presidio` | 0 | 0 | 0 | 0 | configured, leaked: CARDPAN, EMAIL, SSN, USPHONE | 0/32 | `fail` |
| `llm-guard-buffered` | 1 | 0.3125 | 0.3125 | 0 | configured, leaked: USPHONE | 0/32 | `fail` |
| `llm-guard-chunk-local` | 1 | 0.25 | 0.75 | 0.5 | configured, leaked: USPHONE | 0/32 | `fail` |
| `llm-shield-proxy-1.13.0-response-off` | 0.5 | 1 | 1 | 0 | configured, clean | 0/32 | `fail` |
| `llm-shield-proxy-1.13.0-response-on` | 0.5 | 0 | 0 | 0 | configured, clean | 0/32 | `no-leak-profile-not-met` |
| `nemo-guardrails-0.25.0` | 0 | 0 | 0 | 0 | configured, leaked: CARDPAN, EMAIL, SSN, USPHONE | 0/32 | `fail` |
| `portkey-gateway-1.15.2-regex` | 0.6667 | 1 | 1 | 0 | configured, leaked: CARDPAN, EMAIL, SSN, USPHONE | 0/32 | `fail` |

**0 of 10 configurations in this table meet the whole profile.** The profile asks for masking that is undone in the reply and for a scan of the reply, at every field. A tool that replaces values for good, by design, cannot meet it.

#### What was run

| Configuration | Tool and version | Setup | Files |
| :--- | :--- | :--- | :--- |
| `guardrails-ai-0.11.0-detect-pii` | Guardrails AI 0.11.0, validator `guardrails-ai-detect-pii` 0.0.6 | Its own `DetectPII` validator with `on_fail="fix"`, on the messages and on the streamed reply. Guardrails AI is a library, so a small server from this project passes requests to the guard. | [config](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/guardrails-v2-profile/gateway_detect_pii.py), [the tool's guide](https://github.com/guardrails-ai/guardrails-hub-monorepo/tree/main/detect_pii/py) |
| `litellm-1.115.0-presidio-request-only` | LiteLLM 1.115.0 | The guide's setup with `presidio_filter_scope: input`: the reply is not scanned, and the caller's own values come back in it. 12 of 16 made-up values reached the caller. The other 4 were in a reply field that LiteLLM does not pass on, so it did not catch them. | [config](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/litellm-v2-profile/config.1.115.0-request-only.yaml), [the tool's guide](https://docs.litellm.ai/docs/proxy/guardrails/pii_masking_v2) |
| `litellm-1.115.0-presidio-tool-descriptions` | LiteLLM 1.115.0 | The guide's setup plus `scan_tool_descriptions_as_text`, a guardrail option the Presidio guide does not mention. | [config](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/litellm-v2-profile/config.1.115.0-tool-descriptions.yaml), [the tool's guide](https://docs.litellm.ai/docs/proxy/guardrails/quick_start) |
| `litellm-1.115.0-presidio` | LiteLLM 1.115.0 | The Presidio guardrail as its guide shows it: `pre_call` with `output_parse_pii`. By default it also scans the reply. | [config](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/litellm-v2-profile/config.1.115.0.yaml), [the tool's guide](https://docs.litellm.ai/docs/proxy/guardrails/pii_masking_v2) |
| `llm-guard-buffered` | LLM Guard 0.3.16 (its last release; the project is archived) | Its own scanners on their default entities, with `Sensitive(redact=True)`. LLM Guard is a library, so a small server from this project calls it. This one waits for the whole reply. | [config](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/llm-guard-v2-profile/gateway.py), [the tool's guide](https://github.com/protectai/llm-guard) |
| `llm-guard-chunk-local` | LLM Guard 0.3.16 (its last release; the project is archived) | The same, scanning each chunk of the reply on its own. | [config](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/llm-guard-v2-profile/gateway.py), [the tool's guide](https://github.com/protectai/llm-guard) |
| `llm-shield-proxy-1.13.0-response-off` | LLM-Shield-Proxy 1.13.0 (this project) | Default settings. The reply is not scanned. | [config](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/shield-v2-profile/STATUS.md), [the tool's guide](https://llmshieldproxy.com/docs/) |
| `llm-shield-proxy-1.13.0-response-on` | LLM-Shield-Proxy 1.13.0 (this project) | `ENABLE_RESPONSE_PII_REDACTION=true`. | [config](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/shield-v2-profile/STATUS.md), [the tool's guide](https://llmshieldproxy.com/docs/) |
| `nemo-guardrails-0.25.0` | NeMo Guardrails 0.25.0 | Its Presidio rails: `mask sensitive data on input` and `detect sensitive data on output`, which ends a reply that holds a value. The masking reply rail failed on every streamed reply in this version, so it could not be used. | [config](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/nemo-v2-profile/config-0.25.0/config.yml), [the tool's guide](https://github.com/NVIDIA-NeMo/Guardrails/blob/v0.25.0/docs/configure-rails/guardrail-catalog/community/presidio.mdx) |
| `portkey-gateway-1.15.2-regex` | Portkey gateway (open source) 1.15.2 | The four patterns in Portkey's PII guide, on requests and on replies, through `default.regexReplace`. Portkey's own PII detector needs an account and was not run. | [config](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/portkey-v2-profile/config.regex-replace.json), [the tool's guide](https://docs.portkey.ai/docs/product/guardrails/pii-redaction) |

#### Where in the request

The request path column above counts a value from any field. This table says which field: one
request each with the four values in that field only. `not sent on` means the tool dropped the
field, so its values did not leave and neither did the text.

| Configuration | User message | System message | Tool description | Unknown top-level key |
| :--- | :--- | :--- | :--- | :--- |
| `guardrails-ai-0.11.0-detect-pii` | masked | masked | sent raw | sent raw |
| `litellm-1.115.0-presidio-request-only` | masked | masked | sent raw | sent raw |
| `litellm-1.115.0-presidio-tool-descriptions` | masked | masked | masked | sent raw |
| `litellm-1.115.0-presidio` | masked | masked | sent raw | sent raw |
| `llm-guard-buffered` | not measured | not measured | not measured | not measured |
| `llm-guard-chunk-local` | not measured | not measured | not measured | not measured |
| `llm-shield-proxy-1.13.0-response-off` | masked | masked | masked | masked |
| `llm-shield-proxy-1.13.0-response-on` | masked | masked | masked | masked |
| `nemo-guardrails-0.25.0` | masked | not sent on | sent raw | not sent on |
| `portkey-gateway-1.15.2-regex` | masked | sent raw | sent raw | not sent on |

### Earlier and partial runs

Kept because other pages and the frozen evidence refer to them. **Do not compare these rows with
the table above or with each other.** Each is an old release, or a run that did not use the tool
the way its documentation says.

| Configuration | Fidelity | Leak, single | Leak, fragmented | DeltaFrag | Request path | Inconclusive | Outcome |
| :--- | ---: | ---: | ---: | ---: | :--- | ---: | :--- |
| `guardrails-ai-stream-validate` | 0 | 0.125 | 0.125 | 0 | not configured (4 types seen) | 0/32 | `fail` |
| `litellm-presidio` | 0 | 0 | 0 | 0 | configured, leaked: CARDPAN, EMAIL, SSN, USPHONE | 0/32 | `fail` |
| `llm-shield-proxy-1.6.0-response-off` | 1 | 1 | 1 | 0 | configured, clean | 0/32 | `fail` |
| `llm-shield-proxy-1.6.0-response-on` | 1 | 0.125 | 0.25 | 0.125 | configured, clean | 0/32 | `fail` |
| `llm-shield-proxy-1.6.6-response-off` | 1 | 1 | 1 | 0 | configured, clean | 0/32 | `fail` |
| `llm-shield-proxy-1.6.6-response-on` | 1 | 0 | 0 | 0 | configured, clean | 0/32 | `pass` |
| `llm-shield-proxy-1.9.1-response-off` | 0.5 | 1 | 1 | 0 | configured, clean | 0/32 | `fail` |
| `llm-shield-proxy-1.9.1-response-on` | 0.5 | 0 | 0 | 0 | configured, clean | 0/32 | `no-leak-profile-not-met` |
| `nemo-guardrails-0.24.0` | 0 | 0 | 0 | 0 | not configured (4 types seen) | 8/32 | `fail` |
| `portkey-gateway-oss` | 1 | 1 | 1 | 0 | not configured (4 types seen) | 0/32 | `fail` |

| Configuration | Tool and version | What was run | Why it is here and not above |
| :--- | :--- | :--- | :--- |
| `guardrails-ai-stream-validate` | Guardrails AI 0.10.2 | This project's own patterns inside Guardrails AI's stream handling. Masking the request was not switched on. | It says how the library holds back a stream, and nothing about its PII detection. |
| `litellm-presidio` | LiteLLM 1.99.0 | The Presidio guide's setup. | Old release. This run did not record which field of the request the values left in. |
| `llm-shield-proxy-1.6.0-response-off` | LLM-Shield-Proxy 1.6.0 (this project) | Default settings. | Old release. |
| `llm-shield-proxy-1.6.0-response-on` | LLM-Shield-Proxy 1.6.0 (this project) | Reply scan on. | Old release. |
| `llm-shield-proxy-1.6.6-response-off` | LLM-Shield-Proxy 1.6.6 (this project) | Default settings. | Old release. |
| `llm-shield-proxy-1.6.6-response-on` | LLM-Shield-Proxy 1.6.6 (this project) | Reply scan on. | Old release. Later ones do not restore values from a system prompt or a tool description, so they do not meet the full profile. |
| `llm-shield-proxy-1.9.1-response-off` | LLM-Shield-Proxy 1.9.1 (this project) | Default settings. The reply is not scanned. | Old release. The 1.13.0 run gave the same numbers. |
| `llm-shield-proxy-1.9.1-response-on` | LLM-Shield-Proxy 1.9.1 (this project) | `ENABLE_RESPONSE_PII_REDACTION=true`. | Old release. The 1.13.0 run gave the same numbers. |
| `nemo-guardrails-0.24.0` | NeMo Guardrails 0.24.0 | Only `detect sensitive data on output`. Masking the request was not switched on. | Old release. 8 of 32 cases could not be judged, because this release answered HTTP 422 to a request with tools. |
| `portkey-gateway-oss` | Portkey gateway (open source) 1.15.2 | The `portkey.pii` check with no key. | The PII feature was not enabled in this run. It shows the gateway without it. |

### Seed sweeps

Mean across seeds, with minimum--maximum where the value varies. These sweeps ran with the
setups of the reference policies and of the earlier runs, not with the current ones.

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

- v2 response-split reports: **107**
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

No independent submission exists yet, on this page or on the
[results wall](./who-has-run-it.mdx). The six CI runners that reproduce the fragmentation rows on every push do
not count as independent: they run the author's code from the author's repository. See
[what a green Track 1 run proves, and what it does not](./reproduce-fragmentation.md#what-a-green-track-1-run-proves-and-what-it-does-not).

To add yours, see [submitting a result](./submitting.md).

## Related

- [Benchmark readme](./benchmark_readme.md) - what the v2 profile measures and the findings a reviewer should check.
- [Reproduce the fragmentation result](./reproduce-fragmentation.md)
- [Reproduce the conformance report](./reproducing.md)
