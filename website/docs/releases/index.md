---
slug: /releases
title: Release notes
sidebar_label: All releases
description: Release notes for each LLM-Shield-Proxy release from 1.8.0 on, with migration notes for releases that change behaviour.
---

# Release notes

Each proxy release from 1.8.0 on has a page here. It says who must act, what changed, the
affected versions of each security fix, and, for a release that changes behaviour, the
migration notes with the setting that brings the earlier behaviour back. The GitHub Release
for each version carries a short summary that links to its page.

- [1.8.0](1.8.0.md): security release. Request headers, Gemini, Cohere and Bedrock text with
  the deep walk off, and `data:` strings are scanned; the loop breaker keeps no request text;
  the example encryption key is refused; the Redis session vault race is fixed.

Earlier releases are listed on
[GitHub Releases](https://github.com/ninadphalak/LLM-Shield-Proxy/releases). To hear about new
releases, see [Security announcements](../security-announcements.md).
