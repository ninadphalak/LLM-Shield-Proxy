---
title: For data-protection officers
description: What LLM-Shield-Proxy does with personal data, what stays your job under the GDPR, and text you can adapt for an impact assessment and a record of processing.
---

# For data-protection officers

Your team wants to put LLM-Shield-Proxy between its applications and an AI provider. This page
says what the proxy does with personal data, what it does not do, and what stays your job.

It describes the software. It is not legal advice, and using the proxy does not make a deployment
GDPR compliant. The laws and cases on this page were read on 30 December 2026. Check them again
before you rely on them.

## The short version

- The proxy runs in your own infrastructure. The project receives none of your data.
- It replaces the values it detects before a request goes to the AI provider, and puts the real
  values back in the reply.
- What the provider receives can still be personal data. Treat it as such.
- It does not find everything. Names are not found until you set up a name model. From 1.18.0 it
  finds VAT numbers of the EU member states and the national ID numbers of some of them. The
  [list of types](/docs/features/data-protection-pii-redaction/supported-pii-types) says which.
- It keeps the real values for a limited time on your side, in clear text unless you turn on
  [encryption](/docs/features/data-protection-pii-redaction/stateless-redis-ttl-vault) for Redis.

## What the provider receives

The masking mode decides what stands in place of a value.

| Mode | What the provider sees | Can your side turn it back? |
| --- | --- | --- |
| `SYNTHETIC` (default) | A made-up value of the same kind | Yes, with a stored mapping |
| `STRUCTURAL_TAG` | A tag, such as `[EMAIL_1]` | Yes, with a stored mapping |
| `STATELESS_CRYPTO` | The real value, encrypted | Yes, with your encryption key |
| `HMAC` | The type and a keyed digest, the same for the same value | No, but equal values can be linked |
| `SCRUB` | `[REDACTED]` | No |

Everything the proxy does not detect goes to the provider as written. So does the rest of the text.
"The mayor of our town, who had surgery in May" names nobody and can still point to one person.

A made-up value can keep part of the original's form. A made-up IBAN keeps the country, for example.
The [masking page](../features/data-protection-pii-redaction/4-mode-per-request-masking-pipeline.md)
lists what stays.

## Pseudonymous, not anonymous

The GDPR defines pseudonymisation as processing after which data can no longer be linked to a
person without additional information that is kept separately
([Article 4(5)](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng)). Recital 26 says that data
which could be linked to a person by using such information is still personal data.

In the first three modes you hold that information: the mapping or the key. So for you the masked
text stays personal data. `SCRUB` and `HMAC` keep no way back, but the text around the value can
still identify someone. Do not call any mode anonymisation without an assessment of your own.

Can the data be anonymous for the provider, which has no mapping? That depends on the case. In
[EDPS v SRB, C-413/23 P](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=celex:62023CJ0413)
(4 September 2025, paragraph 86), the Court of Justice said that pseudonymised data does not count
as personal data for everyone in every case. It depends on whether others can in fact identify the
person. The case was about the data protection law for EU institutions, which defines personal data
as the GDPR does. The European Data Protection Board has
[guidelines on pseudonymisation](https://www.edpb.europa.eu/our-work-tools/documents/public-consultations/2025/guidelines-012025-pseudonymisation_en)
from January 2025, published for consultation, and
[guidelines on anonymisation](https://www.edpb.europa.eu/system/files/2026-07/edpb_guidelines_202602_anonymisation_v1_en_0.pdf)
from July 2026, which are not final either.

The safe starting point is that the provider processes personal data for you.

## Article by article

| GDPR article | What the proxy does | What you do |
| --- | --- | --- |
| 25, data protection by design | Replaces detected values before the request leaves | Choose the mode, set up name detection, test on your own languages and documents, record why |
| 28, processors | Nothing. The project is not a party: it receives no data and signs no agreement | Have a contract with the AI provider and the hosting provider, and check their sub-processors |
| 30, record of processing | Counts the values it replaced, by type, in its audit log | Keep the record. A draft row is below |
| 32, security | Fewer real values reach the provider. TLS, key checks and signed audit records when you set them up | Protect the proxy, its memory, its Redis store and its logs. They hold or can show real data |
| 35, impact assessment | Gives you facts to put in it | Decide if one is needed, and write it. Draft text is below |
| 44 to 46, transfers | Sends requests to the provider address you set, and to no other by default | Know which country that is, and have a legal basis for the transfer |
| 12 to 22, rights of people | Stored values expire on their own. A command deletes those of one session early | Answer requests, and find the person's data in your other systems too |

The Article 32 text names pseudonymisation and encryption as measures to consider. That makes the
proxy one measure among others, not the whole answer.

## Where the real values are, and for how long

| What | Where | How long by default |
| --- | --- | --- |
| A request that is being handled | Memory of the proxy | Until it is answered |
| Values of a session (`X-Session-ID`) | Memory, or Redis if you connect it. Clear text, in Redis unless you encrypt it | 1 hour after the last use |
| Values kept for the next turn of an OpenAI Responses conversation | The same place, in the same form | 8 hours after the last use |
| A marker that such a turn existed. A hash, with no real value | The same place | 30 days |
| Audit records. No values, but a fingerprint of the caller's key and a session reference | Standard output, or files you choose | Until you delete them |

- `SESSION_TTL_SECONDS` and `NEXT_TURN_VALUES_SECONDS` set the two times.
- `KEEP_VALUES_FOR_NEXT_TURN=false` turns off the second and third stores.
- `SCRUB`, `HMAC` and `STATELESS_CRYPTO` store no mapping.
- From 1.18.0 the [`delete-values` command](/docs/cli#delete-values) deletes the stored values of one session
  or conversation before they expire. It needs the session id or the reply id: the proxy cannot search
  by person.
- Expiry and deletion in Redis do not clean its snapshots, replicas or backups. That part is yours.
- If one key or session belongs to one person, treat the audit records as personal data too.

[Answers for a security review](security-review.md) has more on storage, encryption and logs.

## Transfers outside the EU

Masking does not remove the transfer question. Masked prompts that go to a provider in the United
States are a transfer if they are still personal data.

- **EU-US Data Privacy Framework.** The adequacy decision,
  [Decision (EU) 2023/1795](https://eur-lex.europa.eu/eli/dec_impl/2023/1795/oj), is in force. It
  covers only US companies on the framework's list. An appeal against it, C-703/25 P, is pending at
  the Court of Justice. On 31 July 2026 the European Data Protection Board asked the European
  Commission to look closely at whether a US Supreme Court ruling affects it.
- **Standard contractual clauses.** The Board's 2025 consultation text (paragraphs 63 and 64) says that
  pseudonymisation can be a supplementary measure for a transfer, under conditions. Among them: only
  you hold the information that links the data to people, and the authorities there cannot single
  anyone out. The proxy does not check this for you. Values it misses go out as written.
- **A provider in the EU.** You can point the proxy at one. See
  [providers hosted in Europe](/docs/guides/routers-and-aggregators#hosted-in-europe). An address in the EU does not
  tell you who owns the company or where support staff work. Ask the provider.

## Text for an impact assessment

Change the words in brackets, and check each sentence against your own settings.

> **Measure.** Requests to [AI provider] pass through LLM-Shield-Proxy, version [version], which we
> run in [data center, country]. It looks for [list of types] in each request and replaces each value
> it finds in [mode] mode before the request leaves our network. Real values are restored in the
> reply.
>
> **What remains.** The proxy does not find every value. In our test on [number] synthetic
> documents in [languages], it missed [result]. Values it misses, and the text around a value, reach
> [AI provider]. We therefore treat the requests as personal data.
>
> **Storage.** The mapping between real and replaced values is kept in [memory / Redis] in [country]
> for [time] after its last use. Access is limited to [roles].
>
> **Further measures.** [Contract with the provider, no training on our data, rules for staff on
> what not to enter, review of the test every (period).]

## A row for the record of processing

| Field | Draft |
| --- | --- |
| Purpose | [For example: help staff answer customer mail with an AI model] |
| People and data | [Customers, staff]. [Contact data, contents of messages] |
| Recipients | [AI provider], as processor. [Hosting provider], as processor |
| Transfer to a third country | [None / country, and the basis under Articles 45 or 46] |
| Time limits for erasure | Mapping: [1 hour] after last use, next-turn values: [8 hours]. Audit records: [period]. Provider: [period in the contract] |
| Security measures | Detected values are replaced before they leave our network. [TLS, access control, disk encryption] |

## Before you approve it

1. Ask for a test on synthetic documents that look like yours, in your languages. The
   [detection scorecard](/docs/features/detection-scorecard) covers one synthetic test set, not your
   data.
2. Ask if [name detection](/docs/features/data-protection-pii-redaction/bring-your-own-name-model) is
   on, and which service sees the text for it.
3. Read what the proxy [does not find](/docs/limitations). For a national ID that is not in the
   [list of types](/docs/features/data-protection-pii-redaction/supported-pii-types), or a customer number, a
   [custom pattern](/docs/features/data-protection-pii-redaction/bring-your-own-regex-byor-custom-rules)
   can be added.
4. Check that applications cannot reach the provider without the proxy.
5. Note who gets the alerts, who reviews missed values, and when you look at this again.

## Planned changes to the GDPR

The European Commission proposed changes to the GDPR in November 2025, in the
[Digital Omnibus](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=celex:52025PC0837). The Council agreed
its position on 21 October 2026. It is not law, and this page does not rely on it.

For the AI Act, see [EU AI Act](eu_ai_act.md).
