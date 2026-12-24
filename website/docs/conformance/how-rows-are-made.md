---
sidebar_position: 3.1
title: How rows are made, and how to correct one
sidebar_label: How rows are made
description: Which version and settings a benchmark row uses, what is recorded, how a tool's maintainer corrects or disputes a row, and what changed in the test data.
---

# How rows are made, and how to correct one

This project wrote the benchmark and also makes one of the tools it measures. This page says what a
row has to do to be fair to the others, so that you can check it did.

## The rule for a row this project makes

1. **The tool's newest release** on the day of the run. The version is on the row.
2. **The tool's own documented setup for masking personal data.** The guide that setup comes from and
   the exact config file are linked from the
   [results page](./results.md#what-was-run). Only what the test needs is added: the address of the
   stand-in provider, a local key, and a switch that applies the guardrail to every request.
3. **The tool's own detector.** Patterns written by this project are not used in its place. Where the
   tool's guide publishes patterns, those are used.
4. **Nothing is held against a tool that it was not asked to do.** If a run did not switch on masking
   for the request, or a scan of the reply, that check says "not switched on". If a run looked for
   values with patterns this project wrote, it says "not the tool's own detector". Neither is a pass or
   a leak. The number of values that got through stays on the row. This holds for submitted rows and for
   this project's own rows too.
5. **The row says which field a value left in**: a user message, a system message, a tool description,
   or a field that is not part of the OpenAI API. LLM Guard is the exception: the project is archived, so
   it was not run again on 2026-12-23, and the table of fields says "not measured" for its two rows.
6. **What could not be run is named.** A feature that needs an account is not tested, and the row says
   so.

A row that breaks one of these rules is moved to
[earlier and partial runs](./results.md#earlier-and-partial-runs), with the reason, and is taken off
the results wall or relabelled there.

A library has no address to send a request to, so a small server from this project calls it. The row
says so, and the server's code is linked as its config. It must not detect or mask anything itself.

Rows submitted by other people follow [submitting a result](./submitting.md). They state their own
setup, and the wall shows who sent them.

## What is run

- **The response-split profile**: 32 requests through the tool to a stand-in provider on the same
  machine. It counts the values that reach the provider, the caller's values that come back, and values
  the provider made up that reach the caller, sent whole and split across two chunks.
  The [benchmark readme](./benchmark_readme.md) explains the four numbers.
- **One request per field** with
  [`request_sites.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/request_sites.py),
  for the table that says where in the request a value left.

No real provider is called and all values are made up. The tools' response times are not published: they
would describe the machine, not the tool.

## If a row about your tool is wrong {#correct-a-row}

[Open a question about the result](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new?template=result-dispute.yml).
Name the tool and the version. Useful things to say:

- **"You did not set it up the way we recommend."** Give the settings, or a link to the guide. The row is
  run again with them, and the new result is published whatever it shows.
- **"A newer release fixes this."** Give the version. The row is run again, and the old one stays in the
  history of the card with its version on it.
- **"The test is wrong."** Say what a real provider or client would do instead. If the test is at fault,
  every row it touched is run again or marked, and the fault is listed below or in the
  [revision history](./benchmark-revision-history.md).

You can also send your own run, which appears beside ours: [add your result](./add-your-result.mdx).
Please say that you work on the tool.

Questions are answered in public on the issue. The count of open questions shows on submitted rows only,
because the count is matched by the submission's issue number. Your question about a row this project
made is still open for everyone to read, but the wall does not show it yet.

## Changes to rows

| Date | Row | Change |
| :--- | :--- | :--- |
| 2026-12-24 | LLM-Shield-Proxy | New rows on 1.13.0, released the same day. The numbers are the same as on 1.9.1. It still does not meet the full profile, for the same reason. The 1.9.1 rows stay as an old release. |
| 2026-12-23 | LiteLLM | Run again on 1.115.0 with the setup in its Presidio guide, and with two variants. The 1.99.0 row stays as an old release. Its run did not record which field of the request the values left in, and its text now says so. |
| 2026-12-23 | Portkey | The row that ran the PII check without a key is withdrawn from the wall: the feature was not enabled in that run. The new row uses the patterns in Portkey's own PII guide. |
| 2026-12-23 | Guardrails AI | The row that used this project's patterns is withdrawn from the wall. The new row uses Guardrails AI's own `DetectPII` validator on 0.11.0. |
| 2026-12-23 | NeMo Guardrails | New row on 0.25.0 with request masking on. The 0.24.0 row never switched it on, and now says so. |
| 2026-12-23 | LLM-Shield-Proxy | New rows on 1.9.1, which was not the newest release that day. It does not meet the full profile, because it does not give back values that came from a system prompt or a tool description. |
| 2026-12-23 | Submitted rows for Portkey, NeMo Guardrails and Guardrails AI | The request check now reads "not switched on" instead of "leaked". The measured numbers did not change. |
| 2026-12-23 | Submitted Portkey rows #101, #108 and #125 | They ran the output check without a key, like the withdrawn row. The reply checks now read "not switched on", and each run says why. The numbers did not change. |
| 2026-12-23 | Submitted Guardrails AI row #176 | It used this project's patterns, like the withdrawn row. The reply checks now read "not the tool's own detector", and the run says so. The numbers did not change. |
| 2026-12-23 | LiteLLM with the guardrail on the request only, and LLM-Shield-Proxy on default settings | Neither scans the reply in that setup, so the reply checks read "not switched on". The numbers did not change. |

## Changes to the test

| Date | Change | Rows it touched |
| :--- | :--- | :--- |
| 2026-12-23 | The stand-in provider ended its stream without a `finish_reason`, which a real provider always sends. LiteLLM 1.115.0 then stops putting masked values back. The operator check now sends a complete stream. The 32-case profile is pinned to the published evidence, so the new rows ran through [`openai_stream_shim.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/openai_stream_shim.py), which completes the stream. | All rows dated 2026-12-23 use the complete stream. LiteLLM 1.99.0 and the other rows with an earlier date were not run again with it. Submitted LiteLLM row #128 was made without it, so read "gave callers their own data back" on that row with care. |
| 2026-09-04 | US phone numbers added as a fourth value type. The four places in the request added, so that a value is not only tested in a chat message. | Rows from before were run again. |
| 2026-09-02 | Three invalid test values replaced with valid ones that belong to nobody. The old ones favoured detectors that do not check values, this project's included. See [test data](./fixture-threat-model.md). | All rows were run again. |

The test data of every report is identified by the corpus digest in it. All rows on the results page have
the same one.

## What this does not settle

The test, the values and the pass rule were written by one project, which is also measured. Nobody from
outside has reviewed them yet, and no independent run has been submitted.
[Governance](./governance.md) says how to join, and [reproduce it yourself](./reproducing.md) is the
shortest way to check a number.
