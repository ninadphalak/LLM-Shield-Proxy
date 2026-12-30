---
title: LLM Guard alternative for hiding and restoring personal data
sidebar_label: Coming from LLM Guard
description: LLM Guard is archived. How its Anonymize and Deanonymize scanners map to LLM-Shield-Proxy, what is not covered, and a check that needs no API key.
---

# Coming from LLM Guard

LLM Guard's repository was archived on 9 July 2026. Its README now says that the project and its
associated models on Hugging Face are no longer under active development or maintained. It names no
successor. The code is still on GitHub and PyPI under the MIT license, so an app that uses it does
not have to move today.

If you stay on it, pin its dependencies. On 21 December 2026 a fresh `pip install llm-guard` (0.3.16,
Python 3.12, Windows) installed torch 2.16.0, and `Anonymize` failed to load its default model. With
torch 2.7.1 the same code worked.

This page is for people who used LLM Guard's `Anonymize` and `Deanonymize` scanners with a
`Vault`: replace personal data before the model call, put it back in the reply. LLM-Shield-Proxy
does that one job. It does not replace LLM Guard's other scanners, such as prompt injection and
toxicity. They are listed under [Not covered here](#not-covered-here).

## Two differences to know first

- **It is a service, not a library.** LLM Guard ran inside your Python process. LLM-Shield-Proxy
  is a separate process that your app calls over HTTP. You have one more thing to run, and your
  app can be in any language.
- **It does not find names by default.** LLM Guard's `Anonymize` found people's names out of the
  box with a transformer model. LLM-Shield-Proxy finds structured data by default, such as emails,
  phone numbers, card numbers and keys. It finds names only after you
  [add a name model or a name service](#names). Until then, names reach the provider unchanged.

The [detection scorecard](features/detection-scorecard.md) runs both tools on one synthetic test
set and shows where each one finds more.

## What moves over

| LLM Guard | LLM-Shield-Proxy |
| :--- | :--- |
| `Anonymize(vault)` | On for every request the proxy forwards. |
| `Deanonymize(vault)` | On for every reply. Values are restored in complete replies, in streamed replies and in tool-call arguments. LLM Guard's `Deanonymize` took the whole reply as one string. |
| `Vault()` | Kept by the proxy, one per client key and `X-Session-ID`. In memory, or in Redis with `REDIS_URL`. A session expires after an hour without use (`SESSION_TTL_SECONDS`). |
| Placeholders such as `[REDACTED_EMAIL_ADDRESS_1]` | `ENABLE_SYNTHETIC_SWAPPING=false` gives `[EMAIL_1]`. |
| `use_faker=True` | The default: a made-up value of the same kind, such as another email address. |
| `entity_types=[...]` | All [supported types](features/data-protection-pii-redaction/supported-pii-types.md) are on. List the ones you do not want in `REDACTION_DISABLED_TYPES`. |
| `allowed_names=[...]` | `REDACTION_ALLOW_VALUES`, for exact values of any type except keys and tokens. It also takes `*@example.com`. |
| `hidden_names=[...]` | A [custom pattern](features/data-protection-pii-redaction/bring-your-own-regex-byor-custom-rules.md) for each name. |
| `regex_patterns=[...]` | Custom patterns in the same file. They use RE2, which has no lookbehind and no backreferences. |
| `recognizer_conf`, `use_onnx` | Your own [name model or service](#names). |
| `language="zh"` | `NER_PLUGIN_LANGUAGE` is passed to your name service. The built-in patterns have no language setting. |
| `threshold` | No equivalent. A name service has to apply its own threshold, because the proxy ignores the score. |
| `preamble` | No equivalent. Put the text in your own system message. |
| `is_valid` and the risk score | No equivalent. The proxy masks and forwards. Its audit log records the type and count of what it replaced. |
| `matching_strategy` | Only exact matching. A stand-in that the model rewrote, for example in another letter case, is not restored. |
| `Secrets` scanner | Many keys, tokens and passwords are replaced, and restored in the reply like other values. |
| `Regex` scanner | A custom pattern replaces what it matches. It cannot reject the prompt. |
| `InvisibleText` scanner | Zero-width and other invisible characters are removed from the text the proxy scans, with the exceptions in [Limitations](limitations.md). |
| `Sensitive(redact=True)` output scanner | `ENABLE_RESPONSE_PII_REDACTION=true` replaces personal data that the model produced itself. Off by default. |

Some values that `Anonymize` found by default have no detector here: UUIDs, US bank account numbers,
crypto wallet addresses, and emails written as `john[AT]example[DOT]com`. Some are still replaced
because they look like another type. Add a custom pattern for the ones you need.

## Try it without a provider key

This starts the proxy and sends it test values. `CLEAN` means that none of them reached the
stand-in provider. Run it in a new empty folder outside your project: the trial proxy reads a `.env` in its folder or above it. The first three settings keep test records out of a real audit log and telemetry collector.

```bash
pip install llm-shield-proxy

AUDIT_DURABILITY=best_effort AUDIT_DURABLE_PATH= TELEMETRY_ENABLED=false \
  UPSTREAM_BASE_URL=http://127.0.0.1:8765 UPSTREAM_API_KEY=unused VALID_VIRTUAL_KEYS=sk-demo llm-shield-proxy --host 127.0.0.1 --port 4000 &

pii-leak-benchmark selfcheck --wait 60 --target-base-url http://127.0.0.1:4000/v1 --target-api-key sk-demo
```

Stop it with `kill %1`. It needs Python 3.11 or later. For Docker see [the proxy page](proxy.md),
and for PowerShell see [the PowerShell version](conformance/ci.mdx).

## If you called `scan_prompt`, the model, then `scan_output`

With LLM Guard the code looked like this:

```python
vault = Vault()
prompt, valid, score = scan_prompt([Anonymize(vault)], prompt)
reply = client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": prompt}])
text, valid, score = scan_output([Deanonymize(vault)], prompt, reply.choices[0].message.content)
```

Start the proxy with your provider key and a client key that you choose:

```bash
VALID_VIRTUAL_KEYS=sk-my-client-key OPENAI_API_KEY=sk-your-openai-key llm-shield-proxy --host 127.0.0.1 --port 8000
```

Then remove both scans and point the client at the proxy:

```python
from openai import OpenAI

client = OpenAI(api_key="sk-my-client-key", base_url="http://localhost:8000/v1")
reply = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Write to Jane Doe at jane.doe@example.com"}],
)
print(reply.choices[0].message.content)
```

We ran this against a stub provider that repeats the message it receives. The made-up address
differs from run to run.

```text
provider received:  Write to Jane Doe at troy53@example.com
the app printed:    You wrote: Write to Jane Doe at jane.doe@example.com
```

The email was replaced and restored. The name was not replaced, because no name model was on.

For a provider other than OpenAI, set `UPSTREAM_BASE_URL` and `UPSTREAM_API_KEY`. See the
[deployment guide](deployment.md).

## If you want to call redact and restore yourself

From Python you do not need a server: see [Redact and restore from Python](guides/python-call.md). It
needs version 1.17.0 or later. The rest of this section calls a running proxy.

Use this when your code makes the model call itself, or when the text goes somewhere other than a
model provider. It is also the closest match if you ran LLM Guard as an API server. The proxy needs
no provider key for these two calls:

```bash
VALID_VIRTUAL_KEYS=sk-my-client-key llm-shield-proxy --host 127.0.0.1 --port 8000
```

```python
import uuid

import httpx

shield = httpx.Client(
    base_url="http://localhost:8000",
    headers={"Authorization": "Bearer sk-my-client-key", "X-Session-ID": str(uuid.uuid4())},
)


def call_guard(path: str, text: str) -> str:
    response = shield.post(path, json={"texts": [text]})
    response.raise_for_status()  # on an error, do not send the original text
    return response.json()["texts"][0]


masked = call_guard("/v1/guard/redact", "Write to Jane Doe at jane.doe@example.com")
print("send to the model:", masked)

model_reply = f"Done: {masked}"  # your own model call goes here
print("show to the user:", call_guard("/v1/guard/rehydrate", model_reply))
```

With `ENABLE_SYNTHETIC_SWAPPING=false` set on the proxy, this printed:

```text
send to the model: Write to Jane Doe at [EMAIL_1]
show to the user: Done: Write to Jane Doe at jane.doe@example.com
```

- `X-Session-ID` takes the place of the `Vault` object. Send the same id on both calls. Without it
  the restore call returns the text unchanged.
- Anyone who has the client key and the session id can restore the values. Use a random id for each
  conversation.
- `texts` is a list, so one call can carry several messages.
- For a streamed reply, `/v1/guard/rehydrate/stream` takes one piece at a time and holds back a
  stand-in that is cut in two.

If you use LiteLLM 1.106.0 or later, you do not need this code. It has a
[built-in guardrail](features/litellm-integration.md) that makes these calls.

## Names

There are two ways to turn names on:

- **A name service that you run**, such as Presidio Analyzer or a spaCy or Hugging Face model behind
  a small web server. Set `NER_PLUGIN_URL` to its address. See
  [Bring Your Own Name Model](features/data-protection-pii-redaction/bring-your-own-name-model.md).
- **An ONNX model file** that the proxy loads itself. See
  [Tier 3 ONNX](features/data-protection-pii-redaction/tier-3-quantized-onnx-bert-ner.md).

With the spaCy example from the first page and its small English model, the redact call above gave
`Write to [PERSON_1] at [EMAIL_1]`, and both values were restored.

You can put the model you used with LLM Guard behind the name service. Check its license first.
LLM Guard's default model, `Isotonic/deberta-v3-base_finetuned_ai4privacy_v2`, is published under
CC BY-NC 4.0, a non-commercial license.

A name model makes each request slower. In a streamed reply, names that the model produced itself
are not sent to a name service. Names from your request are still restored.

## Not covered here

LLM-Shield-Proxy handles personal data and secrets only. It has no equivalent for these LLM Guard
scanners:

- **Prompt:** `BanCode`, `BanCompetitors`, `BanSubstrings`, `BanTopics`, `Code`, `EmotionDetection`,
  `Gibberish`, `Language`, `PromptInjection`, `Sentiment`, `TokenLimit`, `Toxicity`.
- **Output:** `BanCode`, `BanCompetitors`, `BanSubstrings`, `BanTopics`, `Bias`, `Code`,
  `EmotionDetection`, `FactualConsistency`, `Gibberish`, `JSON`, `Language`, `LanguageSame`,
  `MaliciousURLs`, `NoRefusal`, `ReadingTime`, `Relevance`, `Sentiment`, `Toxicity`,
  `URLReachability`.

If you depend on any of these, keep them in your app or choose another tool for them. An app can
run those scanners on the prompt and reply and still send the model call through the proxy.

## Limits

- Detection is not complete. It can miss values, and it can replace text that is not personal data.
  Test it on a sample of your own traffic before you rely on it.
- Restoring works only when the model repeats the stand-in exactly.
- With more than one worker or replica, set `REDIS_URL`. Without it, a reply handled by another
  process keeps its stand-ins.
- Text in images is not read. PDF and Word files are read only with `DOCUMENT_SCAN` on.

The full list is in [Limitations](limitations.md).
