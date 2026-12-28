# Streaming Privacy Gateway Tests

**Check your gateway on every pull request:** the [CI guide](./ci.mdx) provides a GitHub Action
with automatic controls, actionable summaries, retained reports and baseline comparisons.

The [specification governance process](/docs/conformance/governance) defines normative changes, independent review, conflicts, versioning, and result labels.

These tests verify how a streaming privacy gateway handles known test values. They report functional results separately from timing, memory, and deployment-specific security claims.

The lab is Apache-2.0 licensed. The specification, vectors, runner, report schema, and LLM-Shield-Proxy tools are fully inspectable and reusable without a license fee, account, hosted service, or paid edition.

How the benchmark relates to the specification, `chunk-invariance` and the proxy:
[How the pieces fit](../proxy.md#how-the-pieces-fit).

## Six Scored Domains

| Domain | Question Answered |
| :--- | :--- |
| **Fragmentation Safety** | Can the client rebuild a value when its replacement token is split across SSE events? |
| **Upstream Data Exposure** | Did the gateway send any unmasked test value to the capture server? |
| **SSE Validity** | Is the response valid SSE, with valid JSON events and a single `[DONE]` marker? |
| **Value Restoration** | Does the client receive the expected original value without placeholder leakage? |
| **Audit Integrity** | Do the signature and sequence checks pass, and does the test detect tampered records? |
| **Memory Boundaries** | Does retained streaming state stay within limits, and does the report correctly track allocations? |

*Note: Latency is a publication requirement (SPG-LATENCY-1), not a scored check. Reports publish measured distributions under `microbenchmarks`.*

Review the [Streaming Privacy Gateway Conformance Specification v1.0.0](./specification-v1.md), see the [published results table](./results.md), [reproduce the local and HTTP profiles](./reproducing.md), or [submit a run](./submitting.md).

**Reproducing the result:** [reproduce the fragmentation result](./reproduce-fragmentation.md) runs in three tracks. Track 1 is offline and takes about seventy seconds, with no gateway or account needed - but it runs two *reference controls* written by this project, one of which is deliberately boundary-blind, so it verifies your copy of the instrument rather than establishing anything about real software. Track 2 costs a Docker install and runs the same comparison around a real Microsoft Presidio analyzer; that is where the finding lives. Track 3 points the harness at your own gateway, including one in production.

## Independent Harness

The HTTP test suite ships as a separate, endpoint-neutral package named **`pii-leak-benchmark`**. This allows you to evaluate any gateway without installing the proxy itself. 

```bash
pip install pii-leak-benchmark
pii-leak-benchmark selfcheck --target-base-url http://127.0.0.1:4000/v1
```

Add `--target-api-key` if your gateway wants a key. `selfcheck` prints one overall result: `CLEAN`,
`LEAK`, `CHECK FAILED` or `NOT MEASURED`. The row for each data type says `contained`, `LEAK` or
`not measured`. `selfcheck` needs no vendor claim. The flat
`pii-leak-benchmark` command takes the claim flags and writes the publishable report
([reproducing](./reproducing.md)).

## Cross-Implementation HTTP Profile

The HTTP profile tests any OpenAI-compatible gateway. It sends fictional personal data through the gateway to a harness-controlled capture server, which inspects the request for leaked test values. The capture server then streams the response back one character per SSE event so the benchmark can verify rehydration fidelity. 

This profile focuses purely on network input/output. It does not measure internal process RSS or audit integrity, which require separate local evidence.

## Claim Levels

- **Project Run:** A gateway contributor publishes the report and exact source version.
- **Independent Run:** Someone unaffiliated with the gateway publishes a report for the same version.
- **Production Profile:** A separate service test that includes HTTP/TLS, concurrent requests, network and model time, errors, and total process memory.

A result becomes `replicated` only after three unaffiliated individuals submit a run of the same gateway and configuration. Until then, the table marks the result as `unreplicated` (including LLM-Shield-Proxy's own results). See [submitting a result](./submitting.md).

Passing the local harness validates deterministic operations but does not establish population-level detector accuracy, a universal latency/memory ceiling, regulatory compliance, or immutable WORM retention.
