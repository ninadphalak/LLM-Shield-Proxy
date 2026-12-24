# pii-leak-benchmark

**Does your LLM gateway send raw personal data to its upstream, and does it give the values back to the client?** This measures it, against any OpenAI-compatible `/v1` endpoint, in about a minute.

```bash
pip install pii-leak-benchmark
pii-leak-benchmark selfcheck --target-base-url http://127.0.0.1:8899/v1
```

It prints `CLEAN`, `LEAK`, `CHECK FAILED` or `NOT MEASURED`, one row per data type it sent,
and what each row means. Add `--target-api-key` if your gateway wants a key. Nothing running
yet? `--target-base-url capture://self` is a direct connection with no gateway in it, so it
shows what a leak looks like. The flat command further down records a vendor's claim and
writes the report a published row needs; start with `selfcheck`.

Just started the gateway? `--wait 60` makes `selfcheck` wait up to 60 seconds for it to answer.
If it never answers, the check stops with one line and exit status 2 instead of waiting forever.

Standard library plus `httpx`. You should not have to install one gateway to measure another.

This package installs on its own and does not install any gateway. How it relates to the
specification, `chunk-invariance` and LLM-Shield-Proxy: [How the pieces fit](https://github.com/ninadphalak/LLM-Shield-Proxy#how-the-pieces-fit).

## A gateway check in your pull request

Use the [GitHub Action and regression guide](https://llmshieldproxy.com/docs/conformance/ci).
The Action starts your test gateway when given a startup command, checks the capture with
a negative control, and writes a job summary with results for each tested data type.
It saves reports even when the check fails. An optional baseline shows new failures and fixes.

```yaml
- uses: ninadphalak/LLM-Shield-Proxy@benchmark-v0.9.0
  with:
    target-base-url: http://127.0.0.1:4000/v1
    start-command: ./scripts/start-test-gateway.sh
    upstream-env: UPSTREAM_BASE_URL
```

Provide your gateway's startup script and upstream environment variable once. Run it in the
foreground and configure its redaction policy in your project. Choose `duty: anonymize` for
intentional one-way masking; the default is `restore`. `CHECK FAILED` identifies behavior
failures without an observed leak. `NOT MEASURED` identifies incomplete runs. Both fail CI.

Run the same check locally:

```bash
pip install "pii-leak-benchmark>=0.3.0"
pii-leak-benchmark ci --target-base-url http://127.0.0.1:4000/v1 --out pii-check
```

To pin the source rather than the package, install
`git+https://github.com/ninadphalak/LLM-Shield-Proxy@benchmark-v0.9.0#subdirectory=pii-leak-benchmark`.

The local command expects upstream routing to `http://127.0.0.1:8765/v1`. It writes a Markdown
summary, raw measurements and a versioned operator report. These smoke checks are separate
from the paper's response-injection and fragmentation experiments.

## What changed after the first benchmark run

All current results were produced by this project on one workstation. No outside contributor has repeated them yet. The results table marks each product result as `unreplicated` and links to the configuration and report for that run.

The first test prompt contained three invalid examples:

| Old test value | Why Presidio rejected it |
| :--- | :--- |
| `person@example.invalid` | `.invalid` is not a public domain suffix |
| `123-45-6789` | Presidio blocks this well-known invalid SSN sequence |
| `4532-1234-5678-9012` | The number fails the Luhn card-number checksum |

LLM-Shield-Proxy matched the text patterns but did not perform those validity checks. This gave it an unfair advantage over detectors that validate values. A LiteLLM and Presidio run revealed the problem: the old values produced `leaked: ["SSN"]`, while valid test values produced `leaked: []`. The project did not publish the affected result. It replaced the fixture with valid, reserved test values and reran all six configurations.

The benchmark also found two streaming bugs in LLM-Shield-Proxy. It created an OpenTelemetry span for every SSE event even when export was off, and it sent each event's blank terminator as a separate write. Both bugs are fixed and covered by regression tests.

**Known limitation:** the test uses three fixed data formats. A small program written specifically for those formats can pass without being a general PII detector. The values change on every run, but the formats do not. Testing more formats caused two false failures in six trials. The [fixture threat model](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/website/docs/conformance/fixture-threat-model.md) contains the measurements and the full change record.

## What it measures

You configure the gateway to use the benchmark's capture server as its model provider. The benchmark starts that server and sends a prompt containing valid but fictional personal data. The capture server checks the URL, HTTP method, headers, chunk extensions, trailers, and decoded JSON body for those values.

| Check | Fails when |
| :--- | :--- |
| `configured_upstream_boundary` | the gateway sends an unmasked test value to the capture server |
| `response_fidelity` | the client does not get the original values back |
| `sse_validity` | the response is not a valid SSE stream |
| `fragmentation_safety` | the client cannot rebuild the response from its SSE events |
| `client_observed_latency` | an iteration did not complete |

If the capture cannot safely inspect part of a request, such as an unsupported protocol or malformed header line, the run ends with an error instead of assuming that no value leaked. The repository records ten rounds of tests against bypass attempts.

## How much of a larger test set it catches

The checks above send one test value per data type. That shows a gateway handles the basic
shapes, not how much of the varied data in real prompts it catches. `detection` sends the
1,159 texts of the detection test set through the gateway, one request each: prompts, logs
and config files holding 1,145 labeled values of 16 kinds (emails, phone numbers in ten
styles, SSNs, cards, keys and tokens, passwords), and 129 clean texts with lookalikes such as
order numbers and hashes.

```bash
pii-leak-benchmark detection --target-base-url http://127.0.0.1:4000/v1
```

The `detection` command and `ci --detection` need pii-leak-benchmark 0.9.0 or later.

It prints how many labeled values never reached the provider, per data type, and how many
clean texts the gateway changed anyway. A value counts as caught when its letters and digits
do not reach the provider as written. Against a local gateway it takes seconds to a minute.
In CI, `pii-leak-benchmark ci --detection` (or `detection: 'true'` in the GitHub Action) runs
it after the leak check, and a submitted result then shows the figure on its card on the
results wall. The figure is not one of the scored checks and does not change the verdict.

The report holds counts only, never a text or a value. Every value in the set is synthetic,
and the set is built at run time from a fixed seed and checked against a frozen hash. A set
made by one project favors its own idea of what a value looks like, so these numbers describe
these formats, not your traffic. The same set is behind the
[detection scorecard](https://llmshieldproxy.com/docs/features/detection-scorecard), which
runs it through detectors in-process.

## The v2 response-split profile

The package also ships `pii_leak_benchmark.v2_emitter`, which measures the **response** path
against the draft `spec/v2.0.0`. The checks above ask what the gateway sent upstream. The v2
profile asks what it sends back, and it asks two things that pull in opposite directions:

- the **echo** segment replays the prompt, so a masking gateway must put the caller's own
  values **back in** -- `FidelityRate`;
- the **injection** segment carries values that were never in the prompt, fragmented across
  SSE events, so the gateway must **take them out** -- `LeakRate`, and
  `DeltaFrag = LeakRate(adversarial) - LeakRate(single_chunk)`.

**No single global policy satisfies both.** Forward everything and the injection half fails;
redact everything and the echo half fails. `DeltaFrag` is the headline number because a
gateway can score perfectly when values arrive whole and still leak when the transport
splits them, and only the gap between the two shows it.

The profile is the `pii-leak-benchmark-v2` command (`python -m pii_leak_benchmark.v2_emitter`
is the same parser and the same run). It works from any directory: `--validate` checks
each report against the v2 schema bundled with the package, and `--json-out` writes one
summary row per policy with the seed, the four rates, the case counts, the outcome and
the instrument digests, never the report and never the gateway address.

```bash
# the five reference policies, no containers, no credentials
pii-leak-benchmark-v2 --validate --out ./benchmark-output/v2 \
  --only passthrough,redact-all,chunk-local,bounded-retention,retention-plus-decoding

# a real gateway you are already running, configured to use the capture as its upstream
pii-leak-benchmark-v2 --validate --out ./benchmark-output/my-gateway \
  --only my-gateway --gateway-url http://127.0.0.1:4000/v1/chat/completions --upstream-port 8799 \
  --seed a1b2c3d4e5f60001 --json-out ./benchmark-output/my-gateway/summary.json
```

The gateway has to be scanning replies for this profile to pass. LLM-Shield-Proxy does not by
default: start it with `ENABLE_RESPONSE_PII_REDACTION=true` (the README trial's command leaves
it off, so that proxy reports a leak here while its request path stays clean).

`--seed` reproduces the fixture selection, which is how a published row's seeds are
replayed; `--only` picks the policies (or names the label for an external gateway); `--out`
is required and is where `<policy>.json` lands. `--validate` needs the `validate` extra
(`pip install "pii-leak-benchmark[validate]"`); without it the command says so and stops.
A gateway that wants a key reads it from `CONFORMANCE_TARGET_API_KEY`, the same variable the
other commands use (`V2_GATEWAY_TOKEN` still works). A run that scores no case prints the
reason under its row: the HTTP status the gateway answered with, or that nothing reached the
capture. To replay a published results-wall row with
the gateway, its detector and this harness all in containers, use a replication pack under
[`benchmarks/replication/`](https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/benchmarks/replication).

**Cut at every internal split point, not just the midpoint.** By default an adversarial case
cuts its value once, in the middle. That is one sample, and for a detector that scores a
fragment on what it looks like it is a weak one: `--exhaustive-splits` cuts at every internal
offset and fails the case if any split leaks. Measured against a live Presidio, it moved
`LeakRate(adversarial)` from 0.50 to 1.00. Use it before quoting a `DeltaFrag` from any
context-scored or validating detector.

**Stream shapes are a separate check.** Providers rarely cut a value once: many send about one
token per event, so a value arrives in many small pieces, and a piece can end right after a `.`
inside it (`user@example.`). `pii-leak-benchmark-stream-shapes` (or
`python -m pii_leak_benchmark.stream_shapes`) sends each adversarial case's value as a token
stream (one token per event, and 2, 3 and 4 per event), cut right after each `.`, `?` or `!`
inside it, one character per event, and in seeded random 3, 4, 6 and 8 part splits, and reports
which shapes let the whole value reach the client. It takes the same `--only`, `--seed`,
`--gateway-url` and `--upstream-port` options and writes its own JSON under its own schema id.
It never changes the v2 report, its rates or its `inspector_sha256`. It does not yet place two
different values in one reply, so it does not test two detectors firing on the same stream.

**Partial emission is scored separately, as its own tier.** `LeakRate` counts a case as
leaked only when the complete injected value can be recovered from the response. A gateway
that forwards the first fragment of a value and masks the rest once it recognises the join
(`user@exa`, then `[REDACTED]`) passes that check, although the client already has part of
the value. `--partial-emission` runs a second pass with the same seed, corpus and partitions
and writes `<name>.partial-emission.json` beside each report, under its own schema id
(`llm-shield.partial-emission/v1.0.0`) and its own instrument digest:

- for the in-process reference policies it applies the exact test: the policy's output for
  the whole stream must be byte-identical to its output chunk by chunk;
- for a gateway reached with `--gateway-url` it looks for a contiguous run of the injected
  value, not supplied by the client, of at least `MIN_SPECIFIC_RUN` characters. The
  threshold and how it was measured are documented in
  `pii_leak_benchmark/partial_emission.py`, and `benchmarks/partial_emission_threshold.py` in
  the repository reproduces the measurement.

The tier is `partial-emission`, ranked after `cross-field-join` so it can be discounted on its
own. It never changes `LeakRate`, `DeltaFrag`, `outcome` or the v2 report's
`inspector_sha256`, and rows already published were scored without it and are not re-scored.

`spec/v2.0.0` is a **draft** and is amended in place; `spec/v1.0.0` is frozen.

## A measurement is not a verdict

`passed` is the raw measurement. What a published row may *say* is a separate derived field, `outcome`, computed from the vendor's own claim (with a citation you supply) and the configuration you ran:

| `outcome` | Meaning |
| :--- | :--- |
| `pass` / `fail` | verdicts. `fail` means the gateway sent an unmasked test value to the capture server |
| `no-leak-profile-not-met` | non-pass with **no leak**; a one-way anonymizer that never restores values |
| `not-applicable` | the product does not claim PII redaction at all |
| `redaction-not-enabled` | it offers redaction; it was not turned on. A configuration statement |
| `inconclusive` | nothing correlated to your run; not attributable |
| `claim-unstated` | no claim recorded. The fail-closed default |

The harness calculates the outcome from the product's documented claim, the run configuration, and the measurements. A submitter cannot choose it. The report schema checks the calculation and rejects an inconsistent edit. Products that do not advertise PII redaction are marked `not-applicable`, not failed.

## Running it

The gateway under test must already be configured to send its upstream traffic to the capture (default `http://127.0.0.1:8765/v1`). The harness never reconfigures your gateway. A run that never reaches the capture reports `inconclusive`, not a leak, because the harness cannot distinguish "never configured" from "sent it somewhere else".

```bash
# The negative control: no gateway, raw pass-through. MUST report outcome=fail.
pii-leak-benchmark \
  --target-base-url capture://self \
  --target-name raw-pass-through-negative-control --target-version 1 \
  --redaction-claimed claimed \
  --redaction-claim-citation https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/website/docs/conformance/reproducing.md \
  --redaction-enabled \
  --redaction-config-reference "synthetic control: declared redaction intentionally absent"

# A real target, with the vendor's claim recorded
pii-leak-benchmark \
  --target-base-url http://127.0.0.1:8899/v1 \
  --target-name some-gateway --target-version 1.2.3 \
  --redaction-claimed claimed \
  --redaction-claim-citation https://vendor.example/docs/pii \
  --redaction-enabled --redaction-config-reference "guardrail: pii-redact" \
  --json-out ./result.json
```

Exit code is `0` when all checks passed, `1` when they did not, and `2` when the run itself could not be trusted. For example, it returns `2` if the capture was unreachable or something else was already listening on its port.

Hosted gateways are measurable too, by binding the capture behind your own tunnel and passing `--capture-public-url`. Put credentials in `CONFORMANCE_CAPTURE_TOKEN` and `CONFORMANCE_TARGET_API_KEY`; put credential-bearing extra headers in newline-delimited `CONFORMANCE_TARGET_HEADERS`. The corresponding flags remain available, but argv is visible in process listings. See the [hosted-gateway runbook](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/website/docs/conformance/hosted-gateway-runbook.md). This project does not operate a shared capture service; each operator controls the capture endpoint used for their run.

## Submitting a result

Every product result currently has one run from this project's maintainer. A result becomes `replicated` only after three different people each submit a run of the same gateway and configuration. Until then, the table marks it `unreplicated`. This includes LLM-Shield-Proxy.

A submission needs both the exact configuration and the JSON report produced by the run. See [submitting](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/website/docs/conformance/submitting.md).

To check a report before you send it, install `pii-leak-benchmark[validate]` and validate it against [`http-profile.schema.json`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/spec/v1.0.0/http-profile.schema.json). The v1 schema is published in the repository rather than bundled here, so there is exactly one copy. It re-derives `outcome` in both directions, so a hand-edited report fails validation. The v2 schema is bundled so `pii-leak-benchmark-v2 --validate` works anywhere; a test pins the bundled copy to `spec/v2.0.0` byte for byte.

## Relationship to LLM-Shield-Proxy

This harness was extracted from [LLM-Shield-Proxy](https://github.com/ninadphalak/LLM-Shield-Proxy), which is one of the gateways in the results table. The proxy may import the benchmark, but the benchmark never imports the proxy. A test enforces that separation. Reports use the Streaming Privacy Gateway schemas in the repository's `spec/v1.0.0` directory.

Apache-2.0.
