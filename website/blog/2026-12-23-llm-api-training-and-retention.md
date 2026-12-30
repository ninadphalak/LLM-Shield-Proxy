---
slug: llm-api-training-and-retention
title: Does the OpenAI, Claude or Gemini API train on your data, and how long is it kept?
description: What the three API providers say about training, abuse logs and stored state, and a one-page record you can fill in for your own account.
authors: [ninad]
tags: [data-retention]
draft: false
---

You have a customer record on the clipboard and a half-written prompt. You stop before you paste.
Where does this end up? Or you sell software to other companies, and one of your customers writes to
ask whether their data is used to train an AI model.

I maintain an open-source proxy that replaces personal data before it reaches a model provider.
People who use it ask me about this, so I read the policy pages. This article tells you what OpenAI,
Anthropic and Google say they do with your API data, which settings change it, and what you can
truthfully tell a customer.

{/* truncate */}

Most of this covers the developer APIs. If you have a personal plan such as ChatGPT Plus or Claude
Max, read the second section. If you buy the models through a cloud provider, that provider's terms
apply instead.

*Checked on 29 December 2026 against the providers' own pages, linked in each section.*

## Training: off by default for the paid APIs

| API | What the provider says |
| --- | --- |
| OpenAI | API data is [not used to train or improve its models](https://developers.openai.com/api/docs/guides/your-data) unless you opt in. |
| Anthropic | API content [may not be used](https://www.anthropic.com/legal/commercial-terms) to train models. Feedback and bug reports that you send [may be](https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training). |
| Gemini, paid | Google [does not use prompts or responses](https://ai.google.dev/gemini-api/terms) to improve its products. |
| Gemini, unpaid | Google [does use them](https://ai.google.dev/gemini-api/terms), and human reviewers may read them. |

**OpenAI has one exception.** OpenAI also trains classifiers that detect abuse. It [may use API
content from "a limited subset of API
customers"](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance)
to train them without an opt-in. This applies to customers who do not have modified retention and
are not managed by the sales team. If you signed up online and never spoke to a salesperson, assume
that this includes you.

**Gemini has a free tier with different rules.** Google tells you not to send sensitive,
confidential or personal information to the unpaid service. Your code looks the same for both. A
call is paid when the Cloud project behind the key has an active billing account. In the European
Economic Area, Switzerland and the United Kingdom, Google applies the paid terms on data use to
both. If you offer an application to users there, you may use only the paid service.

Check the project behind every key you use, including the one a developer made in the first week.

## Personal plans: your chats may be used unless you opt out

You pay for Claude Max or ChatGPT Pro every month, but the providers still treat you as a consumer.
Their commercial terms cover the API and the plans sold to organizations.

| Provider | Commercial: no training by default | Personal: may train unless you opt out | Where to opt out |
| --- | --- | --- | --- |
| OpenAI | API, ChatGPT [Business, Enterprise and Edu](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance) | ChatGPT Free, [Go](https://help.openai.com/en/articles/11989085-what-is-chatgpt-go), Plus and Pro | Data controls: [Improve the model for everyone](https://help.openai.com/en/articles/7730893-data-controls-in-chatgpt) |
| Anthropic | API, Claude [Team and Enterprise](https://claude.com/pricing) | Claude [Free, Pro, Max and Ultra](https://claude.com/pricing) | Privacy settings: [Help Improve our AI models](https://privacy.claude.com/en/articles/12109829-how-do-i-change-my-model-improvement-privacy-settings) |
| Google | Paid Gemini API, Gemini app in [qualifying Workspace editions](https://knowledge.workspace.google.com/admin/generative-ai/generative-ai-in-google-workspace-privacy-hub) | Gemini app with a personal account | Gemini History: [Chat content](https://support.google.com/gemini/answer/13278892) |

Some chats can still be used after you opt out. If you click thumbs up or thumbs down on an answer,
[OpenAI](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance)
and [Anthropic](https://privacy.claude.com/en/articles/10023580-is-my-data-used-for-model-training)
may train on the whole conversation. Anthropic may also use chats that its systems [flag for a
safety review](https://www.anthropic.com/legal/privacy).

Opting out does not delete your old chats:

- **ChatGPT** keeps saved chats [until you delete
  them](https://help.openai.com/en/articles/8983778-chat-and-file-retention-in-chatgpt).
- **Claude** removes a deleted chat from its back-end storage within 30 days. If you allowed
  training, Anthropic may keep a de-identified copy [for up to five
  years](https://privacy.claude.com/en/articles/10023548-how-long-do-you-store-my-data).
- **Gemini** deletes your history after 18 months by default. If you turn history off, Google still
  saves new chats for around two months. It keeps chats that a human reviewed [for up to three
  years](https://support.google.com/gemini/answer/13594961), even if you delete them.

Coding tools follow the account you sign in with. Claude Code on a Pro or Max plan follows the
[consumer
rules](https://privacy.claude.com/en/articles/10023580-is-my-data-used-for-model-training). With an
Anthropic API key, it follows the [commercial
terms](https://www.anthropic.com/legal/consumer-terms). Codex with a personal ChatGPT account
[follows your ChatGPT
setting](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance).

Your company's API settings do not cover a colleague who pastes the same ticket into a personal
ChatGPT account. The consumer rules apply there.

## Abuse logs: kept for 30 or 55 days by default

| API | Default | Can be longer when |
| --- | --- | --- |
| OpenAI | [Up to 30 days](https://developers.openai.com/api/docs/guides/your-data#data-retention-controls-for-abuse-monitoring) | the law requires it, or to protect OpenAI's services or others from harm |
| Anthropic | [Deleted within 30 days](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data) | content is flagged as a policy violation (up to two years), or the law requires it |
| Gemini, paid | [55 days](https://ai.google.dev/gemini-api/docs/usage-policies#how-we-handle-data) | the page gives no longer period |

These logs cannot be switched off with any request parameter. You can ask the provider to keep less,
and the provider decides:

- **OpenAI** offers Zero Data Retention and a lighter option, Modified Abuse Monitoring. You ask the
  sales team, and OpenAI must [approve it
  first](https://developers.openai.com/api/docs/guides/your-data#data-retention-controls-for-abuse-monitoring).
- **Anthropic** offers [zero data
  retention](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention#zero-data-retention-zdr-scope)
  through its sales team. Anthropic switches it on for each organization separately, and it can
  still keep flagged content.
- **Google** sends customers who need guaranteed zero retention [to its enterprise cloud
  platform](https://ai.google.dev/gemini-api/docs/zdr) instead of the Gemini Developer API.

### Retention also depends on the model

Anthropic keeps a list of [Covered
Models](https://support.claude.com/en/articles/15425695-covered-models). Prompts and outputs for
those models are kept for at least 30 days by default, also when you use them through a cloud
provider. Claude Opus 5.6 is on the list, but eligible organizations can keep zero retention with it
for internal use, and for products whose users cannot prompt it.

OpenAI [reserves the
right](https://developers.openai.com/api/docs/guides/your-data#private-retention-with-private-safety-processing)
to make a model ineligible for zero retention for specific customers. It tells those customers in
writing in advance.

If you have zero retention, check it again each time you change the model name in your
configuration.

## Storage: this part depends on your code

Some features store your data. This storage is separate from the abuse logs, which are kept even if
you send `store: false`.

**OpenAI Responses API.** OpenAI [stores response data for at least 30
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
[decides](https://developers.openai.com/api/docs/guides/your-data#v1chatcompletions) whether the
completion is saved. In new organizations it is not saved by default, but somebody can change that.
If you send `store: false`, that request is not saved.

**Files, threads and vector stores at OpenAI.** OpenAI [keeps these until you delete
them](https://developers.openai.com/api/docs/guides/your-data#storage-requirements-and-retention-controls-per-endpoint),
and they are not eligible for zero data retention. You can give uploaded files an expiry date.

**Gemini.** Logging is [on by default](https://ai.google.dev/gemini-api/docs/logs-policy) for
Interactions API calls, and for "Generate Content" calls in projects created on or after 26 October
2026. These logs exist only in projects with billing enabled, and they are private to the project.
Google keeps them for up to 55 days, separately from the abuse logs. A project owner can turn them
off or choose 7, 14 or 28 days. The Interactions API also stores the state of the conversation
[unless you send](https://ai.google.dev/gemini-api/docs/zdr) `store: false`. If you use Grounding
with Google Search, Google stores prompts and output for 30 days, and [you cannot disable
that](https://ai.google.dev/gemini-api/docs/zdr).

**Anthropic.** The [feature
table](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention#feature-eligibility)
shows which features a zero retention arrangement covers.

## Keep a short record for each account

For example:

```text
Provider and product:     OpenAI API (platform account, not ChatGPT)
Organization / project:   acme-prod / support-assistant
Services in between:      None. The app calls OpenAI directly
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

If your calls go through another company first, such as a gateway or a cloud marketplace, write
that down too. It sees the same data and has its own rules for how long it keeps it. If it can
switch to a second model when the first one fails, check that one as well.

Look these three up in your own systems:

1. **Models in use.** Take the names from the running configuration.
2. **Data sharing opt-in.** Look at the setting in the provider's console.
3. **Stored state.** Write a test that captures one outgoing request and fails if `store` is
   missing.

## When a customer asks whether their data trains a model

If you sell software or a service to other companies, their security team may send you a list of
questions before they buy or renew. One of the questions may be: "Do you or your sub-processors
train on our data?" Sub-processors are the companies you pass the data to, such as OpenAI. You can
adapt this answer:

> We send support ticket text to the OpenAI API. OpenAI states that API data is not used to train or
> improve its models unless we opt in, and we have not opted in. OpenAI also states that it may use
> content from some API customers to train classifiers that detect abuse. It keeps abuse monitoring
> logs for up to 30 days, or longer in the cases it lists. We do not use features that store the
> content for longer.

Do not write "your data is never stored". All three providers store some of it by default. OpenAI
requires a signed [business associate
agreement](https://help.openai.com/en/articles/8660679-getting-a-business-associate-agreement-for-the-openai-api)
before you send protected health information through its API. This article is not legal advice.

## What changed, and was it better or worse for you?

I chose the marks. "Worse" means that the provider keeps or uses more of your data than before.

| Date | Provider and product | What changed | For your privacy |
| --- | --- | --- | --- |
| [28 Aug 2025](https://www.anthropic.com/news/updates-to-our-consumer-terms) | Anthropic, personal plans | Trains on chats if the setting is on, and keeps those for up to five years, up from 30 days | 🔴 worse |
| [29 May 2026](https://developers.openai.com/api/docs/changelog) | OpenAI, API | Keeps cached prompts for up to 24 hours by default, unless you have zero retention | 🔴 worse |
| [9 Jun 2026](https://privacy.claude.com/en/articles/15425996-data-retention-practices-for-covered-models) | Anthropic, API | Requires 30-day retention for Covered Models, also from organizations with zero retention | 🔴 worse |
| [26 Oct 2026](https://ai.google.dev/gemini-api/docs/changelog) | Google, Gemini API | Stores "Generate Content" requests by default in new paid projects | 🔴 worse |
| [23 Nov 2026](https://platform.claude.com/docs/en/release-notes/overview) | Anthropic, API | Lets eligible organizations use its most capable models with zero retention, in a beta | 🟢 better |
| [21 Dec 2026](https://support.claude.com/en/articles/15425695-covered-models) | Anthropic, API | Adds Claude Opus 5.6 to the Covered Models | 🔴 worse |

Four of the five changes from 2026 in this table mean that more data is kept by default. One goes
the other way. Providers can change a default without asking you, so read their pages again before
you repeat anything from here. You do control what you send.

## Send less data

Take one real prompt from your application and drop the fields that the model does not need. Replace
the names and numbers that the model only has to repeat back. Put the real values into the reply
yourself.

[LLM-Shield-Proxy](/docs/proxy), the open-source project that I maintain, does this replacement in
front of an existing application. It does not find everything, and its [limits](/docs/limitations)
are listed.

**Next step.** Take one made-up prompt that looks like yours and see what a provider would get:

```bash
pip install llm-shield-proxy
llm-shield-proxy redact "Refund jane.doe@example.com, card 4111 1111 1111 1111"
```

The command starts no server and needs no key. It does not replace names of people unless a name
model is configured.
