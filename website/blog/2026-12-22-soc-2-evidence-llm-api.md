---
slug: soc-2-evidence-llm-api
title: "SOC 2 when your product calls an LLM API: what evidence to prepare"
description: Seven pieces of evidence an auditor may ask for when customer data goes to a model provider, how to produce each one, and what to leave out of your logs.
authors: [ninad]
tags: [soc-2]
draft: false
---

You added a feature that calls a model provider, and the SOC 2 audit is a few months away. This
article lists the evidence to prepare and how to produce each piece.

{/* truncate */}

*Checked on 23 December 2026. Your auditor decides what is enough, so treat this as preparation for
that conversation.*

There is no official AI list to follow. A [research
note](https://labs.cloudsecurityalliance.org/research/csa-research-note-soc2-ai-controls-gap-20260830-csa-styled/)
published by the Cloud Security Alliance in August 2026 says that the AICPA, which owns the SOC 2
criteria, has issued none that are specific to AI, and that auditors map AI questions to the
existing ones. So treat the feature as what it is: customer data that goes to a third party over an
API.

The numbers below, such as CC9.2, refer to the 2017 Trust Services Criteria. This article names the
group each number belongs to and does not quote the text. See the Trust Services Criteria
[on the AICPA site](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022)
for the wording. The download needs a free account.

## 1. A data flow diagram that names the provider

Draw one page: the user, your service, the provider, and every place a prompt or a reply is
written. Include the tracing tool, the error tracker, the evaluation dataset and the queue. For each
arrow, write what kind of data travels on it.

**How to check it.** Take one request in staging and follow it through every system by its request
id. Fix the diagram where it was wrong.

## 2. A vendor file for the provider (CC9.2, risk mitigation)

For the model provider, keep in one folder:

- its current SOC 2 report, with a note of who read it and when.
  [OpenAI](https://trust.openai.com/) and
  [Anthropic](https://privacy.claude.com/en/articles/10015870-what-certifications-has-anthropic-obtained)
  both take requests for theirs through a trust portal;
- the data processing agreement and the date you accepted it;
- its list of sub-processors, and how you hear about changes to it;
- your answers on training and retention, with the date you read them. [This
  article](/articles/llm-api-training-and-retention) has a template.

When you read the provider's report, look for the controls it expects *you* to run. They are called
complementary user entity controls. Write next to each one where you do it.

Ask your auditor whether they see the provider as a "subservice organization". If so, your report has
to disclose it. You can leave its controls out of your own testing, but [you still need a way to
monitor it](https://www.schellman.com/blog/soc-examinations/carveout-vs-inclusive-method).

## 3. Who can call the model, and with which key (CC6.1, logical access)

Be ready to say who can read the provider key and when it was last changed. One key shared by
production, laptops and a notebook makes both questions hard to answer.

Prepare:

- the list of keys at the provider, each with an owner and a purpose;
- the access list of the secret store that holds the production key;
- the ticket for the last rotation, and for the last person who left.

If your provider supports projects or workspaces, give production its own.

## 4. What leaves, and what is done to it first (CC6.7, logical access; C1.1, confidentiality)

C1.1 matters only if confidentiality is in the scope of your report.

Write a short rule that says which data classes may go to the provider. For example: "Ticket text
may be sent. Card numbers, passwords and government ids may not. Emails are replaced first." Then
show that the rule works:

1. Make a test request with made-up values of each forbidden class.
2. Point your application at a local stub in place of the provider.
3. Save what the stub received.
4. Fail the build if a forbidden value is in it.

Keep the CI history of that test. It shows that the check ran on each change during the audit
period, which a policy document cannot show. Say plainly what it does not prove: the values you
planted were caught, and other values might not be.

## 5. A log of the calls, without the content (CC7.2, system operations)

You need enough to answer "what happened on that day" without building a second store of customer
data. One line for each call can do it:

```json
{
  "time": "2026-11-03T09:14:22Z",
  "request_id": "b1f0c2",
  "provider_request_id": "req_example",
  "service": "support-assistant",
  "user_ref": "u_8841",
  "provider": "openai",
  "model": "the-exact-model-name",
  "prompt_template": "refund-reply@14",
  "input_tokens": 812,
  "output_tokens": 164,
  "replaced": {"EMAIL": 2, "CARD": 1},
  "status": 200
}
```

The values are invented. The prompt, the reply and the replaced values are not in it. If you must
keep prompts for debugging, use a separate store with fewer readers and a short retention period,
and add it to the diagram.

OpenAI [recommends logging its request
id](https://developers.openai.com/api/reference/overview#debugging-requests), because its support
team can use it to look into a call.

Decide who looks at this log, and keep the alert rules and a few closed alerts. Send a copy to
storage where the application cannot delete it.

**How to check it.** Pick a day from last month. Count the calls in your log and compare the number
with the usage the provider reports. If they differ, find out why.

## 6. Changes to models and prompts (CC8.1, change management)

A model name or a prompt template changes what your product does with customer data, so treat it like
code. Keep both in the repository, change them by pull request, and require a review.

Try it on yourself: pick three changes to a prompt from the last quarter and find who asked for each,
who reviewed it, and what was tested. If prompts are edited in a web console, you may find no record.

## 7. One incident, written up

Decide what you will do if customer data goes to the provider when it should not have. Who is told,
how is the key revoked, what can the provider delete, and who decides whether customers must be
informed? Practise it once and keep the notes. Agree with your lawyer in advance on when customers
must be told.

## Start before the audit period does

Ask your auditor which dates the report will cover. If it covers a period, evidence for the first
month cannot be produced in the last. The log in section 5 and the test in section 4 have to be
running on the first day.

A short order of work for a small team:

| When | What |
| --- | --- |
| This week | Diagram, vendor file, key list |
| Before the period starts | Call log on, test request in CI, prompts in the repository |
| Every month | Compare log and provider usage, close alerts, note who did it |
| Every quarter | Read the provider's current terms again, review who has access |
| Once in the period | Practise the incident |

Send your auditor this list with your answers before the work starts. If they want something else,
you learn it while there is still time.

## What changes often

- **The criteria.** In October 2026 the AICPA [proposed an
  update](https://www.aicpa-cima.com/news/article/aicpa-proposes-update-of-soc-2-r-trust-services-criteria-to-enhance-the-relevance-usability-and-value-of-cpas-reports)
  that adds AI topics to the guidance. Comments are open until 15 January 2027. If approved, it
  applies to engagements that begin on or after 31 December 2027, and the numbers used here may
  change.
- **The provider's terms.** Retention and training rules changed several times in 2026. Open the
  provider's pages again before you put an answer in front of an auditor.

## Doing sections 4 and 5 without writing the code

You can build both yourself. [LLM-Shield-Proxy](/docs/compliance/soc2), the open-source project
behind this site, replaces the personal data it detects and records the type and count of what was
replaced. In its default mode it can drop records under load, so read [how to make them
durable](/docs/features/enterprise-auditing-compliance/worm-compliant-audit-logging-with-hash-chaining)
before you offer them as evidence. Using it does not make you SOC 2 compliant.

**Next step.** Start with the test in section 4. To see such a test run before you write your own,
follow [the leak check with no API key](/docs/proxy#run-a-leak-check-with-no-api-key). It starts
LLM-Shield-Proxy and reports what reached a stand-in provider.
