---
slug: ai-security-questionnaire
title: "How to answer an AI vendor security questionnaire: 8 sample answers"
description: Eight questions a customer may ask about your LLM feature, a sample answer for each, a command that checks it, and where to answer no.
authors: [ninad]
tags: [security-review]
date: 2027-01-12
---

At the end of this article you have draft answers to eight questions that a customer may ask about the
model provider behind your feature. For each answer you know which setting or test to check before you
send it.

{/* truncate */}

The checks matter. A vague answer brings a second round of questions, and an answer that is too good
can end up in the contract. So write each answer in three parts: the fact, how you know it, and where it
stops being true.

The samples describe a product that calls a model API through LLM-Shield-Proxy 1.13.0, the open-source
project behind this site. The proxy replaces the personal data that it recognises before a request goes
out. If you use another tool, keep the questions and change the answers.

**The sentences in quotation marks are examples.** Fill in the brackets, run the check, and delete each
sentence that is not true for your setup. A setting can change an answer.

## 1. Which AI provider receives our data?

> "Text that users type into the assistant goes to [provider], under our data processing agreement of
> [date]. No other AI provider receives it."

**Check it.** Read the settings of the running proxy. `UPSTREAM_BASE_URL` is the provider. If
`FALLBACK_BASE_URL` is set, name that provider as well. Keep `ALLOW_CLIENT_UPSTREAM_OVERRIDE` off, which
is the default, or an application can choose another one. Then search your code for direct calls.

## 2. Does the provider train on our data, and how long is it kept?

The answer depends on the provider, your account and the model. Use [this
article](/articles/llm-api-training-and-retention) to find it, and write down the date you read the
provider's page.

## 3. What do you remove before the data leaves?

> "Email addresses, phone numbers, card numbers and [other types] are replaced with made-up values when
> our filter recognises them. We test this with planted values."

**Check it.** Run a sentence with invented data through the same settings:

```bash
llm-shield-proxy redact "Call Ana Ruiz on 415-555-0123"
```

Below the text, the output has a table of what was found and a line that says that names are not caught.
With default settings the phone number is replaced and the name is not. So do not write "all personal
data is removed". The form may ask that directly, and the answer is no: no detector is complete. Leave
out the sentence about planted values unless you run such a test.

## 4. Who can use the AI service?

> "Each application has its own key. Requests with any other key are refused and logged."

**Check it.** Send a wrong key to a running test copy:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer not-a-key" \
  -H "Content-Type: application/json" \
  -d '{"model":"test-model","messages":[{"role":"user","content":"hi"}]}'
```

It prints `401`, and nothing goes to the provider. The audit log gets a record with
`"event": "ACCESS_REFUSED"` and a fingerprint of the key. This holds while `OVERRIDE_CLIENT_AUTH` and
`ENABLE_OPEN_BYOK_PASSTHROUGH` are off, which is the default. The proxy has no user accounts, so
questions about single sign-on belong to the systems around it.

## 5. Do you store our prompts?

> "The proxy's audit log records the time, the route, the status, and how many values of each type were
> replaced. It holds no prompt and no reply. [Our tracing tool keeps prompts for N days.]"

The second part is where people make mistakes. The proxy's log is only one place. Look in your
application log, error tracker, tracing tool and evaluation data before you answer.

**Check it.** Send a request with a made-up address such as `ana@example.com` through a test copy, then
search every log you own for that address. In the proxy's audit file you should find a line like this
one, shortened here, and no address:

```json
{"event": "PII_REDACTION_EVENT", "path": "v1/chat/completions", "status_code": 200, "entity_breakdown": {"EMAIL": 1, "PHONE": 1}}
```

One more thing to declare: with a session id, the proxy keeps the real values in memory, or in Redis if
you connect it, so that it can put them back in the reply. It keeps them for `SESSION_TTL_SECONDS` after
the last use, 3600 by default.

## 6. Could someone change the logs?

> "Each record is signed and linked to the one before it. We verify the file every [month]."

This is true only if you write the log to a file and use your own signing key:

```bash
openssl genpkey -algorithm ed25519 -out audit-private.pem
openssl pkey -in audit-private.pem -pubout -out audit-public.pem

export AUDIT_SIGNING_KEY_FILE=audit-private.pem
export AUDIT_DURABILITY=required
export AUDIT_DURABLE_PATH=audit.jsonl
```

**Check it.** Restart the proxy, send a request, and verify the file:

```bash
llm-shield-proxy audit-verify --audit-log audit.jsonl --pubkey-file audit-public.pem
echo $?
```

The exit code is `0`. Now copy the file, change one number in the copy, and verify the copy. The
command names the line and exits with `1`.

There are two limits to state. In the default mode, `best_effort`, records can be dropped under load. And
the file alone cannot show that records were cut from its end. For that you need [checkpoints and storage
that cannot be changed](/docs/immutable-retention).

## 7. What happens when the filter fails?

> "If a request cannot be checked, it is not sent, and the user sees an error."

This is the default, `SHIELD_FAILURE_MODE=FAIL_CLOSED`. With `FAIL_OPEN`, a request can go out
unchecked, so look at the running setting before you use this answer. Also remember what it does not say:
a value that the filter does not recognise is no failure, and it is sent. Pictures are not read at all,
and PDF and Word files are read only when you
[turn that on](/docs/features/data-protection-pii-redaction/pdf-and-word-documents).

## 8. Do your suppliers have a SOC 2 report or a penetration test?

Answer for each supplier separately. For your model provider, ask for its report. For this project the
answer is no to both. It is open source with one maintainer, and it has published no independent test
report. You run it in your own infrastructure, and the project receives none of your data.

Write "no" and say what you do about it. For example: "We run it inside our own network, we pin the
version, and we test it on every change."

## Before you send it

- Put a date and the version of your release on the form.
- Keep the output of each check in a folder, for the next form.
- Search your answers for "all", "never" and "always". Keep the word only where a check supports it.
- Have the person who signs contracts read it. A sentence in a form can become a promise.

## Limits

The samples are not legal advice. The proxy supports some of these answers, but using it does not make
you compliant with any framework. We chose these eight questions, and your customer's form can ask
others.

The project keeps a longer list of [answers for a security review](/docs/compliance/security-review)
about the proxy itself, including several that say no. What it does not catch is on the [limitations
page](/docs/limitations).

Did a check not work, or did a customer ask something that is missing here? [Open an
issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose), without the customer's name.
