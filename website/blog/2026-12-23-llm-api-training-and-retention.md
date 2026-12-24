---
slug: llm-api-training-and-retention
title: Does the OpenAI, Claude or Gemini API train on your data, and how long is it kept?
description: What the three API providers say about training, abuse logs and stored state, and a one-page record you can fill in for your own account.
authors: [ninad]
tags: [data-retention]
draft: false
---

Three questions get mixed together when a team starts sending customer data to a model provider.
Does the provider train on it? How long do they keep it for abuse checks? Do they store it because
of a feature we use? Each one has its own answer and its own setting.

{/* truncate */}

This article covers the developer APIs of OpenAI, Anthropic and Google. The consumer apps have other
rules, summarized near the end. The same models bought through a cloud provider have that
provider's terms, and those are not covered here.

*Checked on 23 December 2026 against the providers' own pages, linked in each section.*

## Training: no by default, with exceptions to know about

| API | What the provider says |
| --- | --- |
| OpenAI | API data is [not used to train or improve its models](https://developers.openai.com/api/docs/guides/your-data) unless you opt in. One exception is described below. |
| Anthropic | It [may not train models on customer content](https://www.anthropic.com/legal/commercial-terms) from its commercial services. Feedback and bug reports that you choose to send [may be used](https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training). |
| Gemini, paid | Google [does not use prompts or responses](https://ai.google.dev/gemini-api/terms) to improve its products. |
| Gemini, unpaid | Google [does use them](https://ai.google.dev/gemini-api/terms), and human reviewers may read them. |

**The OpenAI exception.** OpenAI separates training its models from training the classifiers that
detect abuse. For "a limited subset of API customers" it [may use API content for those safety
classifiers](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance),
and no opt-in is needed. The subset is customers who do not have modified retention and are not
managed by its sales team. If you signed up online and have no sales contact, assume that
you may be in it.

**The Gemini exception.** Google's terms tell you not to submit sensitive, confidential or personal
information to the unpaid service. In your code, an unpaid call looks the same as a paid one. What
makes it paid is the Cloud project behind the key: the project must have an active billing account.
For users in the European Economic Area, Switzerland and the United Kingdom, Google applies the
paid terms on data use to both. The terms also say that an application offered to users there may
use only the paid service.

Check the project behind every key in use, including the one a developer made in the first week.

## Abuse logs: 30 or 55 days by default

| API | Default | Can be longer when |
| --- | --- | --- |
| OpenAI | [Up to 30 days](https://developers.openai.com/api/docs/guides/your-data#data-retention-controls-for-abuse-monitoring) | the law requires it, or it is needed to protect OpenAI's services or others from harm |
| Anthropic | [Deleted within 30 days](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data) | content is flagged as a policy violation (up to two years), or the law requires it |
| Gemini, paid | [55 days](https://ai.google.dev/gemini-api/docs/usage-policies#how-we-handle-data) | the page names legal and regulatory disclosures as a purpose, and gives no longer period |

You cannot switch these logs off in a request. All three providers have a way to ask for less, and
in each case somebody at the provider decides:

- **OpenAI** has Zero Data Retention and a lighter option, Modified Abuse Monitoring. Both need
  [prior approval](https://developers.openai.com/api/docs/guides/your-data#data-retention-controls-for-abuse-monitoring),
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
provider. The first ones were listed on 9 June 2026. Claude Opus 5.6 was added on 21 December 2026.
Eligible organizations can keep zero retention with that model for their own internal use, and for
products whose users cannot prompt it.

OpenAI [reserves the
right](https://developers.openai.com/api/docs/guides/your-data#private-retention-with-private-safety-processing)
to make a model ineligible for zero retention for specific customers, with written notice in
advance.

So "we have zero data retention" is a statement about one account and one model. When somebody
changes the model name in your configuration, check the answer again.

## Stored state: this one depends on your code

Some features only work if the provider keeps your data. This storage is separate from the abuse
logs.

**OpenAI Responses API.** Response data is [stored for at least 30
days](https://developers.openai.com/api/docs/guides/your-data#v1responses) by default. Send
`store: false` if you do not need it:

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
2026. These logs need a project with billing enabled. They are private to your own project, are separate from the abuse logs, and are kept for up to 55 days. A project owner can turn
them off or choose 7, 14 or 28 days. Grounding with Google Search stores prompts and output [for 30
days](https://ai.google.dev/gemini-api/docs/zdr), and there is no way to disable that.

**Anthropic.** The [feature
table](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention#feature-eligibility)
says which features are covered by a zero retention arrangement. Look up each one you use.

Setting `store: false` does not remove the abuse logs. The two are independent.

## The consumer apps are different

Someone on your team may be pasting the same data into a personal account. Those accounts follow
other rules:

- **ChatGPT Free, Plus and Pro:** OpenAI [may use the
  content](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance)
  to train its models unless the user opts out. Saved chats
  [stay until they are deleted](https://help.openai.com/en/articles/8983778-chat-and-file-retention-in-chatgpt).
- **Claude Free, Pro and Max:** chats [are used to improve the
  models](https://privacy.claude.com/en/articles/10023580-is-my-data-used-for-model-training) if the
  user allows it, and flagged chats can be used for safety work. With permission given, data can be
  kept in de-identified form [for up to five
  years](https://privacy.claude.com/en/articles/10023548-how-long-do-you-store-my-data).
- **Gemini Apps:** a setting controls use for training. History is deleted after 18 months by
  default, and chats that a human reviewed are kept [for up to three
  years](https://support.google.com/gemini/answer/13594961).

An answer you give a customer about "the OpenAI API" says nothing about these accounts.

## Write it down once

A customer's security team may ask you these questions. Keep the answers as one short record for
each provider account:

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

1. **Models in use.** Take the names from the running configuration, because a design document can
   be out of date.
2. **Data sharing opt-in.** Look at the setting in the provider's console. An organization owner may
   have turned it on.
3. **Stored state.** Write a test that captures one outgoing request and fails if `store` is
   missing. It will also catch a call that somebody adds next year.

## A true sentence for a questionnaire

"Do you or your sub-processors train on our data?" For the example above, a fair answer is:

> We send support ticket text to the OpenAI API. OpenAI states that API data is not used to train or
> improve its models unless we opt in, and we have not opted in. OpenAI also states that it may use
> content from some API customers to train classifiers that detect abuse. It keeps abuse monitoring
> logs for up to 30 days, or longer in the cases it lists. We do not use features that store the
> content for longer.

Avoid "your data is never stored". With the default settings described above, it is not true for any
of the three.

Whether a retention period is acceptable under your contracts, or under a law such as the GDPR or
HIPAA, depends on your case. Ask your lawyer or data protection officer. OpenAI, for example,
requires a signed [business associate
agreement](https://help.openai.com/en/articles/8660679-getting-a-business-associate-agreement-for-the-openai-api)
before you send protected health information through its API.

## What changes often

Read the provider pages again before you repeat anything from this article. These parts moved during
2026: which models require 30-day retention, who can get zero retention, and the default for Gemini
logs. Write the date next to every answer you give.

## Send less

Everything above is about data after it has arrived. Today you can also look at one real prompt from
your application and ask which fields the model needs. Drop the others. Replace the identifiers that
the model only has to repeat back, and put the real values into the reply yourself.

You can do that in your own code. [LLM-Shield-Proxy](/docs/proxy), the open-source project behind
this site, does it in front of an existing application. It does not find everything, and its
[limits](/docs/limitations) are listed.

**Next step.** Take one made-up prompt that looks like yours and see what a provider would get:

```bash
pip install llm-shield-proxy
llm-shield-proxy redact "Refund jane.doe@example.com, card 4111 1111 1111 1111"
```

The command starts no server and needs no key. It does not replace names of people unless a name
model is configured.
