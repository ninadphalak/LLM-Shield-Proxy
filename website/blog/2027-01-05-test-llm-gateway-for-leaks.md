---
slug: test-llm-gateway-for-leaks
title: "How to test whether your LLM gateway keeps personal data from the provider"
description: Send invented personal data through any OpenAI-compatible gateway, record what arrives on the provider side, and read the result for each kind of data.
authors: [ninad]
tags: [testing, security-review]
date: 2027-01-05
---

At the end of this article you have sent invented personal data through your LLM gateway and seen what
arrives on the provider side. You have a report with one line for each kind of data. The method works for
any gateway that accepts OpenAI-style chat requests, and it needs no provider account.

{/* truncate */}

You cannot see this from your application. A gateway that puts the real values back returns the same reply
as a gateway that removed nothing. You have to look at the other side.

So the test plays both your application and the provider. Your gateway stands in the middle, and the test
compares what it sent with what arrived.

## 1. Install the test and check that it can fail

```bash
pip install pii-leak-benchmark
pii-leak-benchmark selfcheck --target-base-url capture://self --capture-port 8121
```

We used version 0.9.0. The package comes from LLM-Shield-Proxy, the open-source project behind this site,
and does not install the proxy.

`capture://self` means that there is no gateway at all. The result must be `LEAK`. If it is anything else,
no later result means anything.

`--capture-port` is the port of the stand-in provider. The default is 8765.

## 2. Point a test copy of your gateway at the stand-in

Use a test copy with the same redaction settings as production. Do not redirect the production gateway.

Change one setting in the copy: the address of the provider. Set it to `http://127.0.0.1:8121/v1`. Some
gateways want the address without `/v1`. The provider key can be any invented text.

The stand-in listens only while the test runs. If your gateway runs in a container, `127.0.0.1` is the
container itself. The [step-by-step page](/docs/conformance/try-it-from-scratch) shows the address to use
on Docker Desktop and on Linux.

For our proxy, version 1.15.0, the setup was:

```bash
pip install "llm-shield-proxy==1.15.0"
export VALID_VIRTUAL_KEYS=sk-local-test
export UPSTREAM_BASE_URL=http://127.0.0.1:8121
export UPSTREAM_API_KEY=not-a-real-key
llm-shield-proxy --host 127.0.0.1 --port 8120
```

## 3. Run it

Open a second terminal. Give the address of your gateway, and the key that your gateway expects from
clients:

```bash
export CONFORMANCE_TARGET_API_KEY=sk-local-test
pii-leak-benchmark selfcheck --target-base-url http://127.0.0.1:8120/v1 \
  --capture-port 8121 --wait 60 --json-out report.json
```

This is the main part of the report for our proxy:

```text
  CLEAN

  No fixture value reached the upstream; required restore checks passed.

  Requests to capture: 3  |  correlated to this run: 3  |  uninspectable: 0

  Data types tested
    TYPE               RESULT        WHAT IT MEANS
    AWS_ACCESS_KEY_ID  contained     never reached the upstream in this run
    CREDIT_CARD        contained     never reached the upstream in this run
    EMAIL              contained     never reached the upstream in this run
    GITHUB_TOKEN       contained     never reached the upstream in this run
    SLACK_TOKEN        contained     never reached the upstream in this run
    SSN                contained     never reached the upstream in this run
```

## 4. See what a failure looks like

We also wrote a stand-in gateway of about 20 lines that forwards every request unchanged. The same
command, with its address, gave this:

```text
  LEAK

  Raw fixture values reached the upstream: AWS_ACCESS_KEY_ID, CREDIT_CARD,
  EMAIL, GITHUB_TOKEN, SLACK_TOKEN, SSN.
...
LEAK  EMAIL reached the model provider
      you sent:         yvlajecl@example.com
      the provider saw: yvlajecl@example.com  <- nothing removed it on the way
...
  Checks
    client_observed_latency         pass
    configured_upstream_boundary    FAIL
    fragmentation_safety            pass
    response_fidelity               pass
    sse_validity                    pass
```

Four of the five checks pass. The replies were complete and correct, so an application behind this gateway
would notice nothing. Only the check on the provider side fails.

## 5. Read the report

Start with the word at the top:

| Result | Meaning | Exit code |
| --- | --- | --- |
| `CLEAN` | None of the values arrived, and the reply was as expected | 0 |
| `LEAK` | At least one value arrived | 1 |
| `CHECK FAILED` | No value arrived, but the reply was wrong | 1 |
| `NOT MEASURED` | The stand-in saw no request from this run, or the run cannot be trusted | 2 |

Then read the rows. `contained` means that this value, in this format, did not arrive. `LEAK` means that it
did. One row says nothing about another.

Then read the checks:

- `configured_upstream_boundary` is the question of this article: did a value reach the provider?
- `response_fidelity` asks whether your application got its own values back.
- `fragmentation_safety` asks the same about a reply that arrives one character at a time.
- `sse_validity` asks whether the streamed reply was well formed.
- `client_observed_latency` only says that the requests finished.

Two results are easy to misread:

- **`CHECK FAILED` on a gateway that only masks.** Some gateways replace a value with a label and never put it
  back. If that is what you want, add `--duty anonymize`. We tried this with a second stand-in that only
  masks. It went from `CHECK FAILED` to `CLEAN`.
- **`NOT MEASURED`.** This is not a pass. Usually the gateway is not running, or it still sends to another
  address.

## 6. Send more kinds of data

The first test has six values. A second command sends 1,159 invented texts, one request each. They hold
1,145 labelled values of 16 kinds, and some are clean texts that only look sensitive:

```bash
pii-leak-benchmark detection --target-base-url http://127.0.0.1:8120/v1 --capture-port 8121
```

It prints a table with one row for each kind. These are 4 of the 16 rows for our proxy with default
settings:

| Data type | Labeled | Caught |
| :--- | ---: | ---: |
| Email address | 105 | 105 |
| Person's name | 104 | 0 |
| US Social Security number | 68 | 55 |
| Labeled password or secret | 68 | 58 |

Our public [detection scorecard](/docs/features/detection-scorecard) has all 16 kinds, as percentages. It
measures the detector alone on the same texts, and gives 88.8% for all values together with default settings.

The rows matter more than the total. The proxy was `CLEAN` in step 3, and here it caught no name at all.
Names of people are not replaced by default. That needs a
[name model](/docs/features/data-protection-pii-redaction/bring-your-own-name-model). The first test did
not send a name, so it could not tell you.

For the stand-in that forwards everything, the same command reported 0 of 1,145.

## What the test cannot tell you

- **Other kinds of data.** It tests what it sends. A health detail or a customer number of your own is not in
  it. Send a few invented examples yourself, and look at what arrives.
- **Other places in a request.** Both commands put the values in a user message of a streamed chat request.
  They do not try system messages, tool results, files, images or other endpoints.
- **Requests that go around the gateway.** If some code calls the provider directly, this test does not see it.
- **What the gateway keeps.** Its logs and its database need their own check.
- **Next month.** A changed rule or an update can change the result. Run the test again after each change.
  The [CI guide](/docs/conformance/ci) shows how to run it on every pull request.

The known gaps of our proxy are on the [limitations page](https://llmshieldproxy.com/docs/limitations).

If the test finds a leak, first check that redaction is switched on for that kind of data.

Did a step not work for you? [Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) and
say what you ran and what you saw, with invented data only.
