---
slug: keep-personal-data-out-of-ai-chats
title: "Your AI chat titles went to another company. Take personal data out before you send it"
description: Claude chat titles reached an outside company for over two years. What a title gives away, and how to remove emails, numbers and keys before a provider gets them.
authors: [ninad]
tags: [security-review, coding-agents]
date: 2027-01-02
---

You ask an AI chat about a customer, a test result or a contract. The app gives the chat a short title. For more
than two years, Anthropic sent those titles to another company by mistake.

You can't fix a mistake at your provider. You can decide what the provider gets in the first place.

{/* truncate */}

We read the linked pages on 2 January 2027. Both stories below are still moving, so check them again before you
repeat a detail.

## What happened

| | Claude apps | Codex desktop app |
| --- | --- | --- |
| **What was sent** | Titles of chats, projects and artifacts. In some cases, the phone's location | Code changes in the open project, including new files |
| **Who received it** | Sift, a company that detects fraud for Anthropic | OpenAI, through its analytics |
| **For how long** | June 2024 to December 2026 for titles on the web and desktop | June to December 2026 |
| **Did an opt-out help?** | Anthropic's notice names none | 🔴 No. A tester had turned analytics and training off |
| **Not affected** | 🟢 Claude API, Claude Code in the terminal | 🟢 Codex in the terminal, according to press reports |

For Claude, the facts come from
[Anthropic's own notice](https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider).
Anthropic says that it did not share full conversations. It says that it is fixing the problem, and that Sift
is working with it to delete the data.

For Codex, they come from a [test published on GitHub](https://github.com/openai/codex/issues/71902) and an
[earlier review of the app](https://dev.to/nehumorist/auditing-openai-codex-desktop-516-token-cutoffs-live-1-mib-git-diffs-and-unzeroed-sqlite-c48).
The tester put made-up passwords in the project, and the app sent them too. OpenAI called it a bug, turned the
feature off and started to delete the data,
[according to press reports](https://windowsforum.com/news/openai-codex-desktop-bug-sent-git-diffs-despite-analytics-opt-out-cleanup-delayed.459470/).

## What a chat title gives away

A title looks harmless, but a model writes it from your message. We gave two models invented messages and asked
for a title that keeps the details. We did it through LLM-Shield-Proxy, the open-source project behind this
site. It swaps personal data for made-up values before a request leaves your side, and puts the real values back
in the answer.

These are the titles from DeepSeek V4 Pro:

| You wrote about | Title that the provider had | Title that you see |
| --- | --- | --- |
| A customer's email and phone | 🟢 Apology for double charge to mhayes@example.net (758-364-1861) | Apology for double charge to mira.holt@example.com (415-555-0123) |
| A social security number | 🟢 Is 388-07-1810 a valid US SSN format? | Is 219-09-9999 a valid US SSN format? |
| A person and an illness | 🔴 Mira Holt Type 2 Diabetes Breakfast Advice | Mira Holt Type 2 Diabetes Breakfast Advice |

In the first two rows, the provider never had the real values. So it does not matter who else gets the title. The
other company would have received an address and numbers that we made up. GPT-6 Luna gave the same result.

The third row shows the limit. The name and the illness went out as written. The proxy can hide names if you
turn on a name model. It does not hide what a text is about, so leave that out yourself.

## Would this have protected you?

Not if you used the normal Claude or ChatGPT app. You sign in there, and the app sends your message to its own
company over an encrypted connection. A proxy can only clean a message that is sent to the proxy, so you need
an app that lets you choose the address.

Some apps do:

| Where you chat | Can you put a proxy in front? |
| --- | --- |
| claude.ai, and the Claude app with your Claude account | 🔴 No |
| Claude Desktop in [gateway mode](/docs/guides/claude-desktop) | 🟢 Yes. You need an API key, and your chats stay on your computer |
| ChatGPT chats, on the web and in the app | 🔴 We found no setting for it |
| Codex, in the terminal and in the desktop app | 🟢 Yes, with [one settings file](https://docs.litellm.ai/docs/proxy/client_setup/codex_chatgpt_desktop) |
| The Gemini app and website | 🔴 We found no setting for it |
| Gemini CLI | 🟢 Yes, with an API key |
| Google Antigravity | 🟡 With a [company gateway](https://docs.cloud.google.com/gemini/enterprise/docs/ai-developer-tools/connect-enterprise-gateway). We have not tested it |
| Open WebUI, Claude Code or your own application | 🟢 Yes |

We sent the kinds of request that Claude Desktop needs through LLM-Shield-Proxy to the real Claude, and ran the
program inside the Codex desktop app against a real GPT model. We asked Gemini for a chat title in the same way.
The providers got made-up values each time, and the answers had the real ones. We did not click through the two
desktop apps themselves.

A browser extension could clean a message before you press Send. LLM-Shield-Proxy does not have one. Some companies
open the encrypted connection on every computer and check what is inside. That also exposes passwords and bank
pages to the tool that does it, so we don't suggest it for this.

**What about the code changes?** They did not come from a chat. The Codex app read them from the files on the
computer, so cleaning the chat would not have changed them. There is one helpful detail, though.
Researchers found that the app did not send them when it was used with an API key,
[according to press reports](https://www.techtimes.co.uk/chatgpt-desktop-bug-uploaded-code-passwords-openai-1811614).
With a proxy, you use it with an API key.

## What you can do today

**1. Update and restart the apps.** Anthropic asks you to reload open Claude tabs and restart Claude Desktop.

**2. Change any key that was in your code.** Did you use the Codex desktop app between June and December with a
real key in the project? Replace that key. Keep the new one in a file that `.gitignore` lists. In the test on
GitHub, the app did not send such a file.

**3. In a provider's own chat app, leave personal details out.** Write "a customer" instead of the name. Write
"the card" instead of the number. The answer is usually just as good.

**4. For work with real customer data, use a route that you control.** Pick a green row from the table above. To
chat in a browser, follow the [Open WebUI guide](/docs/guides/open-webui). For the desktop app, follow the
[Claude Desktop guide](/docs/guides/claude-desktop). To use Claude Code in the terminal, two commands are enough:

```bash
pip install llm-shield-proxy
llm-shield-proxy agent claude
```

The agent's own telemetry does not go through the proxy. Claude Code has
[one variable](https://code.claude.com/docs/en/env-vars), `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, that turns
off most of it. It also stops automatic updates.

Detection misses some values. Read the [limitations page](/docs/limitations) before you rely on it.

## What this adds up to

A privacy setting is a promise, and a promise can have a bug. In both cases, people outside the company
published the problem before the company did. You can't check a provider's servers. But an email address that
you never sent can't leak from them.

Did you find a statement here that is out of date?
[Open an issue](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new/choose) with the link.
