---
slug: /adopters
title: Who runs it
sidebar_label: Who runs it
description: The public list of people and teams who run LLM-Shield-Proxy or use its companion test tools, and how to add yourself in a minute. Anonymous one-line entries are welcome.
---

import AdoptersList from '@site/src/components/AdoptersList';

# Who runs it

People and teams who run LLM-Shield-Proxy, or use `pii-leak-benchmark`, `chunk-invariance` or
`mcp-ssrf-check`, and chose to say so. Nobody is added without their consent.

<AdoptersList />

This list is built from
[ADOPTERS.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/ADOPTERS.md) in the
repository, so the two always show the same rows.

## Add yourself

It takes a minute:

- open a pull request that adds one row to
  [ADOPTERS.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/ADOPTERS.md): name,
  link, one sentence on how you use it, and `in production` or `testing` if you like; or
- fill in the [I run it](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new?template=i-run-it.yml)
  form, and the maintainer adds the row as you wrote it.

`llm-shield-proxy adopters` prints both links; `llm-shield-proxy adopters --open` opens the form
in your browser.

Anonymous entries are welcome. "A team in fintech" is a complete name.

## Why add yourself

1. **Others in your field can find you.** Someone weighing the proxy for a similar setup can see
   that it runs somewhere like theirs, and who to ask.
2. **It helps keep the project maintained.** This is a single-maintainer project. A list of real
   users is the plainest evidence that the work is used and worth continuing.
3. **A direct line for security news.** The maintainer knows your kind of setup is in use and
   can say in an announcement whether it is affected. To get those announcements, see
   [security announcements](security-announcements.md).

## What a listing means

- It is a statement by the person who added it. This project does not verify entries.
- It is not an endorsement in either direction, and not a partnership, a support agreement or
  a promise of priority.
- The pull request or issue is public and shows your GitHub handle, even when the row itself is
  anonymous.
- To change or remove a row, open an issue or a pull request. It is removed without questions.
