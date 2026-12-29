---
slug: /security-announcements
title: Security announcements
sidebar_label: Security announcements
description: How to hear about LLM-Shield-Proxy security fixes and releases that change behaviour, with or without an account. The proxy itself never checks for updates.
---

import SecurityListForm, {WhenListOn} from '@site/src/components/SecurityList';

# Security announcements

The proxy does not check for updates. It makes no call to PyPI, GitHub or this site, so it
also works with no network at all. To hear about a fix, pick one of the routes on this page.

What is announced:

- security fixes: what was fixed, which version holds the fix, and what to do if you cannot
  upgrade yet;
- releases that change how the proxy behaves, with the setting that brings the old behaviour
  back where there is one.

That is a few announcements a year. Nothing else is sent.

<WhenListOn>

<h2 id="by-email">By email</h2>

<SecurityListForm />

From a terminal where version 1.13.0 or later of the proxy is installed:

```bash
llm-shield-proxy subscribe you@example.org
```

It prints the address and the URL it will send it to, and asks before sending. It sends the
address and nothing else: no version, no install id. Under `AIR_GAPPED_MODE` it sends nothing
and prints the routes below.

**What is stored.** Your email address. The list runs on Buttondown, which keeps it on servers
in the United States. Buttondown also records the IP address the signup came from. This project
uses only the address, and only to send these announcements. The maintainer can see the list
of addresses.

**What is not done.** No open tracking and no click tracking: the mails carry no tracking image
and links are not rewritten. This form loads no script and sets no cookie. It sends your address
straight to Buttondown, without telling it which page you came from. Like every page of this
site, this page counts the visit with Cloudflare Web Analytics, which sets no cookie. Article pages have
comments, which load a script from giscus.app only when you press **Show comments**.

**Confirming.** Nothing is sent until you confirm your address from the first mail you get.

**How to leave.** Every mail ends with an unsubscribe link. You can also reply to any mail and
ask to be removed.

</WhenListOn>

## No account needed: the releases feed

Add this address to any feed reader:

```
https://github.com/ninadphalak/LLM-Shield-Proxy/releases.atom
```

It carries every release: the proxy and the three companion packages. Proxy releases are the
ones tagged `vX.Y.Z`. Nothing is stored about you.

## With a GitHub account: watch releases

1. Open [the repository on GitHub](https://github.com/ninadphalak/LLM-Shield-Proxy).
2. Select **Watch**, at the top right.
3. Select **Custom**.
4. Tick **Releases**. Leave the other boxes unticked unless you want them.
5. Select **Apply**.

GitHub then lists each release in your notifications. For an email as well, check that
**Watching** has **Email** ticked in your
[GitHub notification settings](https://github.com/settings/notifications).

The **Security alerts** box in the same menu does not carry these announcements. GitHub sends
those alerts only to people who manage the repository.

## Dependabot

When a fix is published as a
[GitHub security advisory](https://github.com/ninadphalak/LLM-Shield-Proxy/security/advisories),
GitHub adds it to its advisory database. A repository that lists `llm-shield-proxy` as a pip
dependency and has Dependabot alerts on then gets an alert. GitHub says this can take up to
72 hours. Running the container image is not a pip dependency, so for the image use one of the
routes above.

## After an announcement

Each release's full notes, with what was fixed and the migration notes, are under
[Release notes](releases/index.md). Upgrading is described in [Staying up to date](deployment.md#staying-up-to-date). To report a
vulnerability, see the [security policy](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/SECURITY.md).
