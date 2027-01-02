---
description: What LLM-Shield-Proxy does not catch, does not restore and does not promise, in one page, with a link to the full list.
sidebar_label: Limitations
---

# Limitations and Assurance Boundaries

Read this before you rely on the proxy. This page is a summary. The full list, with the
exact rules, is the root
[`LIMITATIONS.md`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LIMITATIONS.md) file.
That file is the canonical source.

## What it does not catch

Detection is not complete. A value the detectors miss reaches the provider as written. The
[detection scorecard](features/detection-scorecard.md) gives the measured figures per data type, on
synthetic text.

- **Names of people**, unless you set up a
  [name model or a name service](features/data-protection-pii-redaction/bring-your-own-name-model.md). The tested
  model misses most names in lower case or in capitals:
  [what it finds in seven languages](features/data-protection-pii-redaction/names-in-european-languages.md).
- **Text in images.** PDF and Word documents are read only with `DOCUMENT_SCAN` on. It is off by
  default, and it does not read text in their pictures.
- **Some bare numbers.** An SSN without dashes (`536228147`) or a phone number of seven, eight or nine
  digits is sent when no SSN, tax, phone or card word is near it.
- **A password of letters only in a sentence**, such as "my password is sunshine". One with digits
  ("my password is hunter2X9!") is found from 1.18.0, and so is a password after a label
  (`password: sunshine`).
- **A password that reads like a text of an app**, such as `"token": "My secret horse"`, or
  `"Correct horse battery staple"` inside a language file. Two to four words with a number
  (`"Sunny porch 42"`) are replaced there too.
- **Some dates of birth and addresses.** A date of birth is found only right after a label
  such as `DOB:`. A postal address is found only in the US shape, with a house number and a street
  type, or as a PO box, and from 1.18.0 as it is written in Germany, France, Italy, Spain, the
  Netherlands and Poland. A street with no word such as "Straße" or "rue" is found there only with a
  postcode, a label, a heading or a field name.

It also replaces some harmless values, such as a bare 10-digit id or amount that fits a US or
Canadian phone number.

## What it does not restore

- A made-up value that the model shortens or changes may not be turned back into the real one, such as
  "card ending in 4242" or the domain of an e-mail address alone. The reader can then see a realistic
  value that is not the real one. From 1.18.0, another layout of the whole value is recognised: a phone
  number as digits in a `tel:` link, a card with dashes, an e-mail address in capitals.
- A value in your **system prompt** does not come back with the default settings. See
  [the quick start](proxy.md#if-your-system-prompt-holds-contact-details).
- A replaced value inside a URL of a reply shows a placeholder. The main exceptions are a URL that
  you sent and the reply repeats exactly, a host that is an IP address, and `mailto:` and `tel:` links.

Personal data that the model writes on its own is not redacted, unless you set
`ENABLE_RESPONSE_PII_REDACTION=true`.

Speech, pictures and other binary replies arrive as the provider sent them. They are never scanned.
The same goes for text that is not UTF-8, such as a Latin-1 CSV download: stand-ins in it are not
replaced with the real values. With reply scanning on, such a reply labelled JSON is refused with
HTTP 502. With `SHIELD_FAILURE_MODE=FAIL_OPEN`, and
always on the Envoy `ext_proc` listener, it is passed on not scanned instead.

## Requests it does not handle

"Directly" below means that the client calls the provider itself. Nothing in such a request is
scanned or replaced.

- **File uploads** (`/v1/files`), **audio transcription** and **image edits** are sent as
  `multipart/form-data`. Each is refused with HTTP 400 and the code `multipart_not_supported`, and
  nothing reaches the provider. Call the provider directly for these.
- **Gemini file uploads** are refused with HTTP 400. Put the text in the request itself, or upload
  the file directly.
- **The OpenAI Batch API** starts with a file upload, so the input file is refused with HTTP 400. Send
  the requests one by one through the proxy, or run the batch directly.
- **Anthropic Message Batches.** Creating a batch and reading its status go through the proxy. The
  results do not: the SDK fetches them from Anthropic's own address, and the stand-ins in them are not
  replaced with the real values. Send the requests one by one through the proxy when you need the real
  values back.
- **Binary replies to a request with `stream: true`**, such as speech from a server that takes that
  field, can arrive damaged. Leave `stream` out: the file then arrives whole, as sent.
- **The Realtime API** (websocket). A websocket request is refused with HTTP 426 and the code
  `websocket_not_supported`, and nothing reaches the provider. Connect that client directly. This
  holds for the HTTP proxy and the Envoy listener; with the sample configuration Envoy refuses it
  itself, with its own answer.

## Can I exclude a request?

No switch turns the proxy off for a single request. An app or job can get its own rules: give it its
own proxy key, and give that key a role that keeps some types or values as they are. One request can
also choose how values are replaced. See [Can I exclude a request?](policies.md#can-i-exclude-a-request).

## What it does not promise

- It sees only the traffic you send through it. A client that calls the provider directly is not covered.
- It does not make you compliant with SOC 2, HIPAA, GDPR or any other framework. It can support your
  controls: [answers for a security review](compliance/security-review.md).
- When the provider keeps the conversation, a reply can repeat a value of an earlier turn. The proxy restores it
  for `previous_response_id`, for 8 hours after the last use by default. When those values are gone, it refuses
  the request. When it does not know the earlier turn at all, a stand-in stays in the text and a reply header says so. A reply that is fetched later,
  such as an OpenAI background answer, is restored for the same time. When its values are not known, personal data in it
  shows as markers such as `[EMAIL_REDACTED]`. Other conversations kept by the provider are not covered. See
  [follow-up turns](features/data-protection-pii-redaction/stateless-redis-ttl-vault.md#follow-up-turns-without-a-session-id).
- It has no guaranteed latency. `llm-shield-proxy demo` prints the time it adds on your machine.
- CI plays the model provider with a stand-in and calls no live one. See
  [what is tested, and how](what-is-tested.md). The published benchmark results are the maintainer's own
  runs unless they say otherwise.

## Also in the full list

- Storage, memory and encryption keys
- Session ids, which act as secrets within a virtual key
- Provider formats, MCP and Envoy
- Audit records and what they prove

What works and what does not yet for coding agents such as Claude Code and Codex CLI is listed on
[Coding agents](coding-agents.md).

No feature documentation page should be interpreted as superseding or broadening the assurance boundaries defined in the root `LIMITATIONS.md` file.
