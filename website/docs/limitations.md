---
description: What LLM-Shield-Proxy does not catch, does not restore and does not promise, in one page, with a link to the full list.
sidebar_label: Limitations
---

# Limitations and Assurance Boundaries

Read this before you rely on the proxy. These are the limits that matter to most teams. The full
list, with every exact case, is the root
[`LIMITATIONS.md`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LIMITATIONS.md) file.
That file is the canonical source.

## What it does not catch

Detection is not complete. A value the detectors miss reaches the provider as written. The
[detection scorecard](features/detection-scorecard.md) gives the measured figures per data type, on
synthetic text.

- **Names of people**, unless you set up a
  [name model or a name service](features/data-protection-pii-redaction/bring-your-own-name-model.md).
- **Text in images.** PDF and Word documents are read only with `DOCUMENT_SCAN` on. It is off by
  default, and it does not read text in their pictures.
- **Some bare numbers.** An SSN without dashes (`536228147`) or a phone number of seven digits is sent
  when no word near it says what it is.
- **A password in a sentence**, such as "my password is hunter2". A password after a label
  (`password: hunter2`) is found.
- **Some dates of birth and addresses.** A date of birth needs a label right before it, such as `DOB:`.
  Postal addresses are found in the US form only.

It also replaces some harmless values, such as a 10-digit order number that fits a US phone number.

## What it does not restore

- A made-up value comes back as the real one only when the model repeats it as it was written. A model
  that shortens or rewrites it breaks the link.
- A value in your **system prompt** does not come back with the default settings. See
  [the quick start](proxy.md#if-your-system-prompt-holds-contact-details).
- A replaced value inside a URL of a reply shows a placeholder.

Personal data that the model writes on its own is not redacted, unless you set
`ENABLE_RESPONSE_PII_REDACTION=true`.

## What it does not promise

- It sees only the traffic you send through it. A client that calls the provider directly is not covered.
- It does not make you compliant with SOC 2, HIPAA, GDPR or any other framework. It can support your
  controls: [answers for a security review](compliance/security-review.md).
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
