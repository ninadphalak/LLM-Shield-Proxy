---
slug: llm-api-training-and-retention
title: Does the OpenAI, Claude or Gemini API train on your data, and how long is it kept?
description: What the three API providers say about training, abuse logs and stored state, and a one-page record you can fill in for your own account.
authors: [ninad]
tags: [data-retention]
draft: false
---

You have a customer record on the clipboard and a half-written prompt. You stop before you paste.
Where does this end up? Or a client has asked you in writing whether their data trains somebody's
model, and "I think not" will not do as an answer.

I maintain an open-source proxy that replaces personal data before it reaches a model provider.
People who use it ask me about this, so I read the policy pages. By the end you will know what
OpenAI, Anthropic and Google say they do with your API data, which settings change it, and what you
can truthfully tell a client.

{/* truncate */}

The one question hides three: training, the logs kept to catch abuse, and the storage that comes
with a feature you use. Each has its own setting.

Most of this covers the developer APIs. If you have a personal plan such as ChatGPT Plus or Claude
Max, the second section is yours. Models bought through a cloud provider come with that provider's
terms, which are not covered here.

*Checked on 29 December 2026 against the providers' own pages, linked in each section.*

## Training: the APIs say no, with exceptions

| API | What the provider says |
| --- | --- |
| OpenAI | API data is [not used to train or improve its models](https://developers.openai.com/api/docs/guides/your-data) unless you opt in. |
| Anthropic | API content [may not be used](https://www.anthropic.com/legal/commercial-terms) to train models. Feedback and bug reports that you send [may be](https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training). |
| Gemini, paid | Google [does not use prompts or responses](https://ai.google.dev/gemini-api/terms) to improve its products. |
| Gemini, unpaid | Google [does use them](https://ai.google.dev/gemini-api/terms), and human reviewers may read them. |

**The OpenAI exception.** OpenAI separates training its models from training the classifiers that
detect abuse. For "a limited subset of API customers" it [may use API content for those safety
classifiers](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance),
and no opt-in is needed. The subset is customers who do not have modified retention and are not
managed by its sales team. If you signed up online and never spoke to a salesperson, assume that you
may be in it.

**The Gemini exception.** Google tells you not to send sensitive, confidential or personal
information to the unpaid service. The trouble is that an unpaid call looks exactly like a paid one
in your code. The difference sits in the Cloud project behind the key, which must have an active
billing account. For users in the European Economic Area, Switzerland and the United Kingdom, Google
applies the paid terms on data use to both, and an application offered to users there may use only
the paid service.

Check the project behind every key in use, including the one a developer made in the first week.

## If you have a personal plan, the default flips

You can pay every month for Claude Max or ChatGPT Pro and still be a consumer in the provider's
terms. "Commercial" means the API and the plans sold to organizations. Paying more does not move you
across.

| Provider | Commercial: no training by default | Personal: may train unless you opt out | Where to opt out |
| --- | --- | --- | --- |
| OpenAI | API, ChatGPT [Business, Enterprise and Edu](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance) | ChatGPT Free, [Go](https://help.openai.com/en/articles/11989085-what-is-chatgpt-go), Plus and Pro | Data controls: [Improve the model for everyone](https://help.openai.com/en/articles/7730893-data-controls-in-chatgpt) |
| Anthropic | API, Claude [Team and Enterprise](https://claude.com/pricing) | Claude [Free, Pro, Max and Ultra](https://claude.com/pricing) | Privacy settings: [Help Improve our AI models](https://privacy.claude.com/en/articles/12109829-how-do-i-change-my-model-improvement-privacy-settings) |
| Google | Paid Gemini API, Gemini app in [qualifying Workspace editions](https://knowledge.workspace.google.com/admin/generative-ai/generative-ai-in-google-workspace-privacy-hub) | Gemini app with a personal account | Gemini History: [Chat content](https://support.google.com/gemini/answer/13278892) |

The switch has gaps. Click thumbs up or thumbs down on an answer, and
[OpenAI](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance)
and [Anthropic](https://privacy.claude.com/en/articles/10023580-is-my-data-used-for-model-training)
may train on the whole conversation, even if you opted out. Anthropic may also use chats that its
systems [flag for a safety review](https://www.anthropic.com/legal/privacy).

Opting out deletes nothing. ChatGPT keeps saved chats [until you delete
them](https://help.openai.com/en/articles/8983778-chat-and-file-retention-in-chatgpt). A Claude chat
that you delete leaves the back-end storage within 30 days, but if you allowed training, a
de-identified copy may be kept [for up to five
years](https://privacy.claude.com/en/articles/10023548-how-long-do-you-store-my-data). Gemini
deletes your history after 18 months by default. With history off, it still saves new chats for
around two months, and chats that a human reviewed stay [for up to three
years](https://support.google.com/gemini/answer/13594961), even if you delete them.

Coding tools follow the account you sign in with. Claude Code on a Pro or Max plan has the [consumer
rules](https://privacy.claude.com/en/articles/10023580-is-my-data-used-for-model-training). With an
Anthropic API key it has the [commercial ones](https://www.anthropic.com/legal/consumer-terms).
Codex with a personal ChatGPT account [follows the ChatGPT
setting](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance).

So an answer about "the OpenAI API" says nothing about the colleague who pastes the same ticket into
a personal account.

## Abuse logs: 30 or 55 days by default

| API | Default | Can be longer when |
| --- | --- | --- |
| OpenAI | [Up to 30 days](https://developers.openai.com/api/docs/guides/your-data#data-retention-controls-for-abuse-monitoring) | the law requires it, or to protect OpenAI's services or others from harm |
| Anthropic | [Deleted within 30 days](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data) | content is flagged as a policy violation (up to two years), or the law requires it |
| Gemini, paid | [55 days](https://ai.google.dev/gemini-api/docs/usage-policies#how-we-handle-data) | the page gives no longer period |

No request parameter switches these logs off. You can ask for less, and somebody at the provider
decides:

- **OpenAI** has Zero Data Retention and a lighter option, Modified Abuse Monitoring. Both need
  [prior
  approval](https://developers.openai.com/api/docs/guides/your-data#data-retention-controls-for-abuse-monitoring),
  and the request goes to the sales team.
- **Anthropic** has [zero data
  retention](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention#zero-data-retention-zdr-scope)
  by arrangement with its sales team. It is switched on for each organization separately, and
  flagged content can still be kept.
- **Google** sends customers who need guaranteed zero retention [to its enterprise cloud
  platform](https://ai.google.dev/gemini-api/docs/zdr) instead of the Gemini Developer API.

### The model matters too

Anthropic keeps a list of [Covered
Models](https://support.claude.com/en/articles/15425695-covered-models). For those, prompts and
outputs are kept for at least 30 days by default, also when you reach the model through a cloud
provider. Eligible organizations can keep zero retention with one of them, Claude Opus 5.6, for
their own internal use, and for products whose users cannot prompt it.

OpenAI [reserves the
right](https://developers.openai.com/api/docs/guides/your-data#private-retention-with-private-safety-processing)
to make a model ineligible for zero retention for specific customers, with written notice in
advance.

So "we have zero data retention" is true of one account and one model. Somebody changes the model
name in your configuration, and the sentence may stop being true.

## Stored state: this one depends on your code

Some features only work if the provider keeps your data. This storage is separate from the abuse
logs, and you control it.

**OpenAI Responses API.** Response data is [stored for at least 30
days](https://developers.openai.com/api/docs/guides/your-data#v1responses) by default. Send `store:
false` if you do not need it:

```python
response = client.responses.create(
    model=MODEL,
    input=prompt,
    store=False,
)
```

**OpenAI Chat Completions.** If you leave `store` out, a project setting named "API call logging"
[decides](https://developers.openai.com/api/docs/guides/your-data#v1chatcompletions). For new
organizations the default is that the completion is not saved, but the setting can be changed.
Sending `store: false` settles it for the request.

**Files, threads and vector stores at OpenAI.** The [endpoint
table](https://developers.openai.com/api/docs/guides/your-data#storage-requirements-and-retention-controls-per-endpoint)
lists them as kept until deleted and not eligible for zero data retention. Uploaded files can be
given an expiry date.

**Gemini.** Logging is [on by default](https://ai.google.dev/gemini-api/docs/logs-policy) for
Interactions API calls, and for "Generate Content" calls in projects created on or after 26 October
2026. These logs need a project with billing enabled, are private to it, and are kept for up to 55
days, separately from the abuse logs. A project owner can turn them off or choose 7, 14 or 28 days.
The Interactions API also stores the state of the conversation [unless you
send](https://ai.google.dev/gemini-api/docs/zdr) `store: false`. Grounding with Google Search stores
prompts and output for 30 days, and [there is no way to disable
that](https://ai.google.dev/gemini-api/docs/zdr).

**Anthropic.** The [feature
table](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention#feature-eligibility)
says which features are covered by a zero retention arrangement.

Setting `store: false` does not remove the abuse logs.

## Write it down once

Keep one short record for each provider account:

```text
Provider and product:     OpenAI API (platform account, not ChatGPT)
Organization / project:   acme-prod / support-assistant
Models in use:            (exact names from the production config)
Endpoints and features:   Responses API; no files, no hosted tools
Data we send:             ticket text; may include names, emails, order numbers
Used for model training:  No, by default. Data sharing opt-in: checked, off
Safety classifiers:       Possible; no modified retention, no sales contact
Abuse log retention:      Up to 30 days, with the exceptions on the page
Stored state:             store=false on every call; test in ci/test_store_flag.py
Zero data retention:      Not requested
Contract:                 DPA accepted on (date), by (name)
Source pages read on:     (date)
Next check:               When the model or a feature changes, or in 3 months
```

Three lines need more than a search:

1. **Models in use.** Take the names from the running configuration, because design documents go out
   of date.
2. **Data sharing opt-in.** Look at the setting in the provider's console. An organization owner may
   have turned it on.
3. **Stored state.** Write a test that captures one outgoing request and fails if `store` is
   missing.

## An answer to paste into a client's questionnaire

The client from the opening may put it in a security questionnaire: "Do you or your sub-processors
train on our data?" Paste this and adapt it. It matches the example record above:

> We send support ticket text to the OpenAI API. OpenAI states that API data is not used to train or
> improve its models unless we opt in, and we have not opted in. OpenAI also states that it may use
> content from some API customers to train classifiers that detect abuse. It keeps abuse monitoring
> logs for up to 30 days, or longer in the cases it lists. We do not use features that store the
> content for longer.

Avoid "your data is never stored". By default, it is not true for any of the three. If you handle
health data, OpenAI requires a signed [business associate
agreement](https://help.openai.com/en/articles/8660679-getting-a-business-associate-agreement-for-the-openai-api)
before you send protected health information through its API. This article is not legal advice.

## What changed, and in which direction

The arrows are my judgement: ↓ means more of your data is kept or used than before, ↑ means less.

- **Anthropic, personal plans ↓** [28 August
  2025](https://www.anthropic.com/news/updates-to-our-consumer-terms): announced that it would train
  on chats when the setting is on, and keep them for up to five years, up from 30 days.
- **Anthropic, API ↓ then ↑** [9 June
  2026](https://privacy.claude.com/en/articles/15425996-data-retention-practices-for-covered-models):
  Covered Models began to require 30-day retention, a change only for organizations that had zero
  retention. Opus 5.6 joined on 21 December. Since [23
  November](https://platform.claude.com/docs/en/release-notes/overview), a beta lets eligible
  organizations use such models with zero retention.
- **OpenAI, API ↓** [29 May 2026](https://developers.openai.com/api/docs/changelog): cached prompts
  are kept for up to 24 hours by default, no longer only in memory, unless you have zero retention.
- **Google, API ↓** [26 October 2026](https://ai.google.dev/gemini-api/docs/changelog): new paid
  projects store "Generate Content" requests by default.

Read the pages again before you repeat anything from here, and date your answer.

## Send less

Everything above is about data that has already left. Take one real prompt from your application and
drop the fields that the model does not need. Replace the identifiers that the model only has to
repeat back, and put the real values into the reply yourself.

[LLM-Shield-Proxy](/docs/proxy), the open-source project that I maintain, does this in front of an
existing application. It does not find everything, and its [limits](/docs/limitations) are listed.

**Next step.** Take one made-up prompt that looks like yours and see what a provider would get:

```bash
pip install llm-shield-proxy
llm-shield-proxy redact "Refund jane.doe@example.com, card 4111 1111 1111 1111"
```

The command starts no server and needs no key. It does not replace names of people unless a name
model is configured.
