---
title: Using it with patient data
description: One path for a team that sends patient data to an LLM provider. Start the proxy, turn on name detection, check what leaves, and read what the proxy does not find.
---

# Using it with patient data

This page is for a team that builds LLM features on patient data and wants fewer identifiers to
reach the model provider. It puts the steps from other pages in one order. It does not make a
deployment HIPAA compliant. The [HIPAA page](/docs/compliance/hipaa) says what the proxy can and
cannot support.

Dates of birth, postal addresses and name detection through `NER_PLUGIN_URL` need 1.13.0 or
later. If `pip index versions llm-shield-proxy` does not list 1.13.0 yet, build the image from
this repository, as the Presidio compose file in step 2 does.

## 1. Put it in the request path

Pick the wiring that matches what you run today.

- **You call the provider from your app.** Point the client's `base_url` at the proxy. See
  [Put it in front of your provider](/docs/proxy).
- **You run LiteLLM 1.106.0 or later.** Add the built-in guardrail to `config.yaml`:

```yaml
guardrails:
  - guardrail_name: llm-shield
    litellm_params:
      guardrail: llm_shield_proxy
      mode: [pre_call, post_call]
      default_on: true
      api_base: http://localhost:8000
      api_key: os.environ/LLM_SHIELD_PROXY_API_KEY
```

An older LiteLLM starts with this config and sends every request unredacted. Check the startup
log as [Running behind LiteLLM](/docs/features/litellm-integration) describes.

The guardrail does not cover every LiteLLM route. On releases up to the time of writing,
Gemini-native `generateContent` and `streamGenerateContent` requests reach the provider as
written. See [which routes it covers](/docs/features/litellm-integration#turn-it-on).

## 2. Turn on name detection

Patient names are not found by default. Without a name model, a name in a prompt reaches the
provider as written.

The repository has a compose file that runs Microsoft Presidio next to the proxy, on a network
with no published port:

```bash
cd examples/integrations/name-model
OPENAI_API_KEY=sk-... docker compose -f docker-compose.presidio.yml up
```

Presidio receives the request text before redaction, so it must run inside your network. With
`NER_PLUGIN_ON_ERROR=refuse` (the default), a request whose names could not be checked is
answered with HTTP 503 and is not sent. Pin both images to versions you have tested.

## 3. Turn on document reading, if you send files

PDF and Word files in a request are not read unless `DOCUMENT_SCAN` is on. With it on, the text in
them is redacted. Text inside pictures and scanned pages is not read, and a file the proxy cannot
read is refused by default. See [PDF and Word documents](/docs/features/data-protection-pii-redaction/pdf-and-word-documents).

## 4. Check what leaves

Run the leak check with synthetic values before any real data goes through:

```bash
pii-leak-benchmark selfcheck --wait 60 \
  --target-base-url http://127.0.0.1:8000/v1 --target-api-key sk-shield-demo
```

It prints `CLEAN` when no test value reached the upstream. This covers the test values only. Run
your own synthetic clinical notes through it too, and count what is missed and what is replaced
by mistake.

## 5. Know what is not found

These identifiers from the HIPAA Safe Harbor list are not found by pattern:

- dates other than a date of birth after a label, such as admission, discharge and death dates
- a city, county or ZIP code on its own
- names, unless step 2 is set up
- text in images and scanned documents

The full list is in [limitations](/docs/limitations). Plan for these gaps with your own controls,
such as keeping those fields out of prompts.

## 6. Answer your customer's security review

A hospital or clinic that buys your product will ask how patient data is handled.
[Answers for a security review](/docs/compliance/security-review) has short answers you can
adapt.

## Get help

The maintainer offers a [30-day pilot](/docs/design-partner-pilot) on your own test setup. If
you run it, you can [add yourself to the adopters list](/docs/adopters).
