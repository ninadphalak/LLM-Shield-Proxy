---
slug: /releases
title: Release notes
sidebar_label: All releases
description: Release notes for each LLM-Shield-Proxy release from 1.8.0 on, with migration notes for releases that change behaviour.
---

import {SubscribeSection} from '@site/src/components/SecurityList';

# Release notes

Each proxy release from 1.8.0 on has a page here. It says who must act, what changed,
what each security fix does, and, for a release that changes behaviour, the
migration notes with the setting that brings the earlier behaviour back. The GitHub Release
for each version carries a short summary that links to its page.

- [1.17.0](1.17.0.md): minor release that changes behaviour. `Shield` redacts a text and restores the
  reply from Python, without a server; a character written as `\uXXXX` is read as that character, and a
  value written with JSON escapes comes back as the value; guides for Haystack, Dify and Open WebUI.
- [1.16.0](1.16.0.md): minor release that changes behaviour. One proxy serves several providers, and
  the path of a request decides where it goes; `llm-shield-proxy agent` works with a claude.ai sign-in
  and with Gemini CLI; follow-up turns in the Responses API keep their values; token counts cover more
  providers.
- [1.15.0](1.15.0.md): minor release that changes behaviour. A function signature in code is sent as
  written; with `ENABLE_RESPONSE_PII_REDACTION` on, a streamed reply is scanned like a whole one and
  the caller's own values are left alone; with several workers, the idle threads of the local name
  model sleep at once (`ONNX_ALLOW_SPINNING`).
- [1.14.0](1.14.0.md): minor release that changes behaviour. The values in a role of the policies
  file are checked at the start; some configurations no longer start; a switch with an off word in
  quotes is now off; `check-policies` checks a policies file without starting the proxy; the Vault
  client accepts a CA from `CA_BUNDLE_FILE`; the stand-in of an IBAN keeps its country.
- [1.13.0](1.13.0.md): minor release that changes behaviour. Security fixes in policy loading,
  `/v1/mcp`, request scanning, air-gapped mode, replies and logs; some configurations no
  longer start; the MCP tool rules of the policies file apply; a replaced value inside a reply's URL
  shows a placeholder; a wrong `X-Shield-Virtual-Key` is refused on every route; passwords and keys
  after a label are replaced (`DETECT_LABELED_SECRETS`); dates of birth and US postal addresses are
  replaced; the Envoy `ext_proc` listener protects requests; tool calls are translated on the OpenAI-to-Claude path; Bedrock requests can be signed with an AWS role
  (`BEDROCK_AUTH=sigv4`); your own name service (`NER_PLUGIN_URL`); PDF and Word documents
  (`DOCUMENT_SCAN`, off by default); Helm and Terraform kits.
- [1.12.0](1.12.0.md): minor release that changes behaviour. Ids, type tags, model names and media
  fields are scanned (`REFERENCE_FIELD_SCAN`); a reply that is not streamed is restored in every
  field; the password of a URL is replaced (`DETECT_PASSWORDS`); Gemini file uploads are refused; a
  provider 4xx is no longer retried; `TELEMETRY_ENABLED=false` stops the usage count; text with
  nothing to replace is forwarded as written.
- [1.11.0](1.11.0.md): minor release that changes behaviour. A streaming client that did not ask
  for usage no longer gets the usage chunk (`FINOPS_STREAM_USAGE_TO_ALL_CLIENTS`); held text of a
  chat reply arrives in the chunk with `finish_reason`; IPv6 addresses before a dot and a port, and
  two joined addresses, are replaced; quieter start-up lines for a guard-only Shield; a LiteLLM
  contract test.
- [1.10.0](1.10.0.md): minor release that changes behaviour. IPv6 addresses in text are replaced
  (`DETECT_IPV6_ADDRESSES`); the provider key goes in `x-goog-api-key` on the Gemini API and in
  `api-key` on Azure OpenAI (`UPSTREAM_KEY_HEADER`); a client key in `api-key` is accepted;
  google-genai works with its default `api_version`.
- [1.9.1](1.9.1.md): security fix release. A value right after a JSON escape such as `\n` is found
  in tool-call arguments, request headers, URL query values and base64, percent-encoded and
  HTML-entity text. No new settings.
- [1.9.0](1.9.0.md): minor release that changes behaviour. `ALLOW_INSECURE_SHIELD_ENCRYPTION_KEY` is
  removed; the URL path and query are scanned (`REQUEST_PATH_PII_POLICY`); a provider 429 or 529 goes
  back to the client instead of being retried (`RETRY_ON_RATE_LIMIT`); native Anthropic, Responses,
  Gemini and Ollama traffic goes through intact with the caller's values restored; every route scans
  the request in one place; provider reads have time and size bounds; the proxy refuses to start on a
  settings or custom patterns file it cannot use; named URL query parameters are forwarded; the guard
  API limits are higher and `/v1/guard/redact` writes an audit record; new Tier 1 formats; logs no
  longer carry provider URLs, error text or HTTP/2 header values; an optional per-session scan cache
  (`SCAN_CACHE_ENABLED`); a smaller install; an arm64 image; new settings `REDACTION_ALLOW_VALUES`,
  `REDACTION_DISABLED_TYPES` and `SYNTAX_HASHES`; `llm-shield-proxy demo` and `redact`.
- [1.8.0](1.8.0.md): security release. Request headers, Gemini, Cohere and Bedrock text with
  the deep walk off, and `data:` strings are scanned; the loop breaker keeps no request text;
  the example encryption key is refused; the Redis session vault race is fixed.

To move from an older version to the newest, see [Upgrading](../upgrading.md).

Earlier releases are listed on
[GitHub Releases](https://github.com/ninadphalak/LLM-Shield-Proxy/releases). To hear about new
releases, see [Security announcements](../security-announcements.md).

<SubscribeSection />
