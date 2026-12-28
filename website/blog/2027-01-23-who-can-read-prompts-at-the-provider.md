---
slug: who-can-read-prompts-at-the-provider
title: "Who can read your LLM prompts, in your company and at the provider?"
description: A one-page table to fill in on who can read the prompts your application sends to OpenAI, Anthropic or Gemini, for how long, and which setting changes that.
authors: [ninad]
tags: [security-review]
date: 2027-01-23
---

At the end of this article you have a one-page table to fill in. For each place that keeps a prompt, it asks
who can read it, for how long, and which setting changes that. You also have what three providers say about it.

{/* truncate */}

It covers the developer APIs of OpenAI, Anthropic and Google, not their chat apps or the same models bought
through a cloud provider. We read the linked pages on 27 December 2026. They change often, so read them again
before you repeat an answer. This is not legal advice. Your own counsel decides what your contracts require.

Whether providers train on the data, and the full retention rules, are in an
[earlier article](/articles/llm-api-training-and-retention).

## The table to fill in

Copy it once for each provider account. The sections below help with the first three rows.

| Place | Who can read it | For how long | What changes that |
| --- | --- | --- | --- |
| Stored logs or responses at the provider | [Roles, and names of the people who have them] | [From your setting] | [Storage setting, roles] |
| Files, batches and agent sessions at the provider | [Roles and names] | [Often until you delete them] | [Deletion, roles] |
| Abuse monitoring at the provider | [The provider's reviewers] | [From the provider's page] | [Provider approval or a program] |
| Your application logs and error tracker | [Everyone with an account there] | [Your setting] | [Log level, roles, retention] |
| Your tracing tool | [Everyone in that project, and the vendor if it is hosted] | [Your setting] | [Content capture, roles] |
| Your gateway or proxy | [Its administrators] | [Your setting] | [Content logging, roles] |

Write names in the second column, not only roles. "Developer" can be two people or forty.

## OpenAI

**Your colleagues.** Response objects from the Responses API are saved for 30 days by default, and they
[can be viewed on the dashboard's logs page](https://developers.openai.com/api/docs/guides/conversation-state).
Chat completions are saved if the request or the project setting "API call logging"
[says so](https://developers.openai.com/api/docs/guides/your-data#v1chatcompletions).

The [permissions page](https://developers.openai.com/api/docs/guides/rbac) says that the same permissions
govern the API and the dashboard. In its table, the project roles "owner" and "member" can read and write in the
Responses API, and "viewer" cannot. The organization role "reader" can do so too, and organization roles apply
to all projects. The table has no row for the logs page itself. Check with the provider, or
sign in as a person with the lowest role and look.

Do not forget traces. The OpenAI Agents SDK has
[tracing on by default](https://openai.github.io/openai-agents-python/tracing/) and shows it in a dashboard. Its
spans can hold the inputs and outputs of model calls and functions.

**People at OpenAI.** OpenAI [limits its access](https://openai.com/enterprise-privacy/) to stored API data to
two groups. One is authorized employees who need it for engineering support, possible abuse or legal
compliance. The other is outside contractors, bound to confidentiality, who only review for abuse.

**What changes it:**

- `store: false` in the request keeps the response out of the saved objects. It does not change the abuse logs.
- `trace_include_sensitive_data` set to false keeps content out of the SDK's traces.
- Zero Data Retention or Modified Abuse Monitoring removes customer content from the abuse logs, with exceptions.
  Both [need OpenAI's approval](https://developers.openai.com/api/docs/guides/your-data#data-retention-controls-for-abuse-monitoring).

## Anthropic

**Your colleagues.** We found no statement on the pages below that ordinary Messages API requests are shown to
your team in the Claude Console. Check with the provider. Three other places do show content:

- **Agent sessions and files.** The Console role "Developer"
  [can view session traces and download files](https://support.claude.com/en/articles/10186004-claude-console-roles-and-permissions).
- **Batches.** Results can be downloaded for 29 days. They are
  [open to requests from the same workspace](https://platform.claude.com/docs/en/build-with-claude/batch-processing),
  and to people who may view that workspace's batches in the Console.
- **API keys.** The role "Workspace Limited Developer" cannot open sessions or download files in the Console. The page says of
  these limits: ["They aren't a security control."](https://platform.claude.com/docs/en/manage-claude/workspaces)
  With an API key, that person has the same access as a Workspace Developer.

**People at Anthropic.** Automated systems check prompts and responses. A small team of approved reviewers
[can look at what those systems find](https://platform.claude.com/docs/en/manage-claude/enterprise-frontier-safeguards/human-review-and-access-transparency).
This human review is on by default for new workspaces that use Anthropic's storage.

**What changes it:**

- Eligible enterprise organizations can turn human review off for a workspace, on the same page. Some features,
  such as batches, then stop working there.
- [Access Transparency](https://platform.claude.com/docs/en/manage-claude/access-transparency) records each time
  a person at Anthropic views covered content. It is not on for every account, and the page lists what it leaves out.
- Separate workspaces limit which colleagues can reach batches, files and sessions.

## Google Gemini API

**Your colleagues.** Request logs appear in AI Studio for projects with billing. Logging is
[on by default](https://ai.google.dev/gemini-api/docs/logs-policy) for the Interactions API, and for Generate
Content in projects created on or after 26 October 2026. Google lists the
[permissions needed to view them](https://ai.google.dev/gemini-api/docs/troubleshoot-ai-studio#iam-permissions),
which the Google Cloud role "Logs Viewer" includes. Logs stay for up to 55 days. Logs that somebody saves to a
dataset have no end date.

**People at Google.** For flagged content, the
[abuse monitoring page](https://ai.google.dev/gemini-api/docs/usage-policies) says that only authorized
employees can access the data for human review. The unpaid service is different: human reviewers
[may read what you send](https://ai.google.dev/gemini-api/terms), also to improve products. In the European Economic Area, Switzerland and the United Kingdom, the
paid terms on data use apply to it too.

**What changes it:**

- `store` set to false on a request, or the project's [logging setting](https://ai.google.dev/gemini-api/docs/logs-datasets).
- A shorter period for logs: 7, 14 or 28 days.
- A project with billing, so that the paid terms apply.

## Your own three rows

These often have more readers than the provider does. Ask three things about each system:

1. Does it store the text of prompts, or only times and token counts?
2. Who has an account? Export the user list. Include support staff, contractors and the vendor.
3. What happens on an error? A failed request is often logged in full when a successful one is not.

Then test the answers. Send one invented customer through the real feature, wait a few minutes, and search
each system for that invented email address. Ask a colleague with the lowest role to do the same search.

## What nobody has to be trusted with

A setting limits who can read a stored value. A value that never arrives needs no setting.

We sent one invented record through LLM-Shield-Proxy 1.15.0, the open-source project behind this site. A small
recorder took the provider's place. The start commands and the recorder are in
[step 5 of the article on a printed key](/articles/coding-agent-printed-an-api-key). This was the message:

```text
Summarise this customer. Priya Nair, priya.nair@example.com, phone 415-555-0142, card 4111 1111 1111 1111, SSN 219-09-9999. Asked for a refund after a hospital stay.
```

This is what the recorder received. The made-up values differ on each run:

```text
Summarise this customer. Priya Nair, justinmurphy@example.net, phone 238-523-3767, card 4065917858289050, SSN 056-10-4562. Asked for a refund after a hospital stay.
```

The email, phone, card and SSN never reached the place where a provider would store them. The name and the
hospital stay did.

## Limits

- **Names pass by default**, and so does meaning, such as the hospital stay. Detection misses other values too.
  See the [limitations page](/docs/limitations).
- **It protects only what comes after it.** Your application's own logs and traces are written before the proxy,
  so they keep the real values.
- **A proxy is one more row in the table.** With a session id, this one holds the real values
  [for a set time](/docs/compliance/security-review) so that it can restore them.
- **The table describes one account on one day.** Fill it in again when you change a model, a feature or a role.

Did you find a statement here that no longer matches a provider's page?
[Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) with the link.
