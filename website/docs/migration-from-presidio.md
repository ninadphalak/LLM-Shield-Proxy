---
title: "Presidio for LLM calls: library or proxy?"
sidebar_label: Migrating from Microsoft Presidio
description: When Microsoft Presidio is enough, when a proxy in front of the LLM API saves work, and what each one finds on the same test set.
---

# Migrating from Microsoft Presidio

Microsoft Presidio finds and masks personal data. You use it as a Python library or run it as a
service. It is not an LLM gateway. For LLM calls, something has to call it for each request and, if
you want the real values back, restore them in the reply. Your own code can do that. So can a
gateway: LiteLLM, for example, ships a
[Presidio guardrail](https://docs.litellm.ai/docs/proxy/guardrails/pii_masking_v2).

LLM-Shield-Proxy is a separate proxy that your app calls in place of the provider. It replaces the
personal data and secrets it detects in the request, and restores them in the reply, streamed or
not.

## When Presidio is enough

- You need to find or mask text, and nothing has to be restored in a model's reply.
- Your gateway already calls Presidio, and that setup does what you need.
- You need names of people to be found without further setup. Presidio finds them by default. This
  proxy finds none until you add a name model or a name service.
- You depend on a Presidio entity type that has no equivalent in the [table below](#step-2-entity-mapping).

## When a proxy saves work

- You want values restored in replies, also in streamed replies and tool-call arguments, without
  writing that code.
- You want keys, tokens and passwords replaced as well. Presidio ships no recognizers for secrets.
- You want to change only the base URL and the key in your app.

You can also use both. The proxy can send text to your Presidio Analyzer to find names.

## What each one finds

The [detection scorecard](features/detection-scorecard.md) runs both tools on one synthetic test
set. Presidio does better on some rows, among them names of people and US Social Security numbers.
The proxy does better on others, such as secrets. See the scorecard for the figures.

## Comparison

| Feature | Microsoft Presidio | LLM-Shield-Proxy |
| :--- | :--- | :--- |
| **Architecture** | Python library or HTTP services | Standalone reverse proxy / sidecar |
| **Streaming (SSE)** | Your code, or a gateway that calls Presidio, handles the stream | Restores values in the streamed reply, including a value split across events |
| **Secret Detection** | No secret recognizers included | Built-in patterns for known key formats and an entropy check |
| **Auditing** | No signed audit log | Hash-chained, Ed25519-signed audit logs |

## Step 1: Client Reconfiguration

To test LLM-Shield-Proxy, simply point your LLM client at the proxy instead of the upstream provider.

```python
# Before (Direct to provider, relying on inline Presidio)
client = OpenAI(api_key="sk-...", base_url="https://api.openai.com/v1")

# After (Routing through LLM-Shield-Proxy)
client = OpenAI(api_key="sk-my-client-key", base_url="http://localhost:8000/v1")
```

The client now sends a key the proxy knows, listed in its `VALID_VIRTUAL_KEYS`, and the proxy
sends your provider key upstream (`OPENAI_API_KEY`, or `UPSTREAM_API_KEY` for other hosts). A
provider key sent by the client is rejected with a 401 unless `ENABLE_OPEN_BYOK_PASSTHROUGH` is
on. See the [deployment guide](deployment.md).

## Step 2: Entity Mapping

If your compliance policies depend on specific Presidio entity types, use this table to map them to LLM-Shield-Proxy entities.

| Presidio Entity | LLM-Shield-Proxy Entity | Detection Engine |
| :--- | :--- | :--- |
| `PERSON` | `PERSON` | Tier 3 (an ONNX model, or your Presidio Analyzer through `NER_PLUGIN_URL`; no fallback detector) |
| `EMAIL_ADDRESS` | `EMAIL` | Tier 1 (Regex) |
| `PHONE_NUMBER` | `PHONE` | Tier 1 (Regex) |
| `US_SSN` | `SSN` | Tier 1 (Regex) |
| `CREDIT_CARD` | `CREDIT_CARD` | Tier 1 (Regex) |
| `IP_ADDRESS` | `IP_ADDRESS` | Tier 1 (Regex) |
| `MEDICAL_LICENSE` | No equivalent. `MRN` is a medical record number, which is a different thing. | |
| `IBAN_CODE` | `IBAN` | Tier 1 (Regex) |
| `UK_NINO` | `UK_NINO` | Tier 1 (Regex) |
| `CRYPTO` (wallet addresses) | No equivalent. Add a [custom pattern](features/data-protection-pii-redaction/bring-your-own-regex-byor-custom-rules.md). | |
| No Presidio equivalent | `AWS_API_KEY`, `GITHUB_PAT`, `SLACK_TOKEN`, `JWT_TOKEN`, `SSH_PRIVATE_KEY` | Tier 1 (Regex) |
| Custom (high-entropy) | `SECRET_KEY` | Tier 2 (Shannon Entropy) |

*Note: Tier 1 (Regex) and Tier 2 (Entropy) are enabled by default. Tier 3 (NER) is opt-in: either the `[ner]` extra and an ONNX model, or `NER_PLUGIN_URL` pointing at the Presidio Analyzer you already run, which keeps finding names while the proxy handles the rest. See [Bring Your Own Name Model](features/data-protection-pii-redaction/bring-your-own-name-model.md).*
