---
title: Answers for a security review
description: Short answers about LLM-Shield-Proxy for a vendor security questionnaire. Where it runs, what leaves the network, how it fails, what it logs, and its limits, with a link to the page behind each answer.
---

# Answers for a security review

A team that puts LLM-Shield-Proxy in its product is often asked about it in a customer's vendor
questionnaire. These answers describe the proxy as shipped. Check each one against your own
settings before you send it, because a setting can change the answer. The proxy supplies
technical controls. It does not make a deployment compliant with any framework.

## Where does it run?

In your own infrastructure: a container, a Python package, or the Helm chart. There is no hosted
service and no account. The source is Apache 2.0. See the [deployment guide](/docs/deployment).

## What data leaves the network?

The request goes to the model provider you configure, with the values the proxy detected replaced
by stand-ins. Values it does not detect are sent as written. Out of the box the proxy calls only
that provider. A fallback provider, Redis, a name-detection service and telemetry are each off
until you configure them. Telemetry is off by default. When it is on, it sends trace spans and
usage counts to the address you set; the usage count holds no request or reply text.

## Where are the real values kept?

In the session vault inside your network: in the proxy's memory for one worker, or in Redis when
you run several. Entries expire after `SESSION_TTL_SECONDS`, 3600 seconds by default. Real values
are also in the proxy's memory while it handles a request, so run it inside your trust boundary.

## What happens when something fails?

`SHIELD_FAILURE_MODE=FAIL_CLOSED` is the default. If a request cannot be masked, it is not sent.
If Redis cannot be reached, a request that needs it is refused with HTTP 503. Behind LiteLLM, a
request is blocked when the proxy is unreachable. The settings are in the
[deployment guide](/docs/deployment).

## What does it log?

The log records the type and count of what was replaced, never the value. Audit records can be
hash-chained and signed with Ed25519. The default audit mode is best effort; the `durable` and
`required` modes write to an append-only file. See [immutable retention](/docs/immutable-retention)
for what the audit trail does and does not prove.

## Who can call it?

Clients send a key from `VALID_VIRTUAL_KEYS`; any other key is refused with HTTP 401. The
provider key stays on the proxy, so clients never hold it. Inbound TLS and mTLS, and client
certificates for provider calls, are supported.

## How do we know the release is genuine?

Release images on GitHub Container Registry are signed with cosign and carry SPDX SBOMs. From
1.13.0 the images on Docker Hub and the Helm chart are signed too.
[Signed supply chain](/docs/features/secure-infrastructure-service-mesh/ci-cd-supply-chain-security)
shows how to verify them.

## How complete is detection?

Not complete. Names are found only with a name model or service. Some identifiers, such as dates
other than a labeled date of birth, are not found by pattern. Test it on synthetic samples of your
own data before you rely on it. See [limitations](/docs/limitations) and the
[published test results](/docs/conformance/results).

## How are vulnerabilities handled?

Report them privately as [SECURITY.md](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/SECURITY.md)
describes. Fixes are published for the latest release line only. To hear about them, see
[security announcements](/docs/security-announcements). The
[penetration test scope](/docs/pentest-scope) lists what the proxy promises.

## Who supports it?

It is an open-source project with one maintainer. There is no support contract or SLA. A
[30-day pilot](/docs/design-partner-pilot) with the maintainer's help is available for
evaluation.
