# Token Usage Cost Estimates

[⬅️ Back to Features Catalog](/docs/features-overview)

The proxy counts tokens for each proxy key and model, so one key for each developer or team gives a
figure for each of them. It counts tokens, not money: it is not a bill, and there is no budget or
spending cap. Metering is on by default (`ENABLE_FINOPS_METERING`).

Counted, streamed or not: OpenAI chat and legacy completions, embeddings, the Responses API,
Anthropic Messages (also chat converted for Anthropic), Gemini `generateContent`, and Ollama
`/api/chat` and `/api/generate`. Not counted: Ollama and Gemini embeddings, Claude on Vertex AI,
Bedrock's own routes, a Responses API reply fetched later with GET (background mode), and the
tokens Anthropic spends on compacting a conversation on its side. Through the Envoy listener, only
streamed OpenAI and Anthropic replies are counted.

`prompt` includes input that Anthropic reports as read from or written to its cache, and
`completion` includes Gemini thinking tokens. Cached input counts in full, although providers price
it differently. A stream that ends early, for example with Esc in Claude Code, counts what the
provider had reported until then: for Anthropic the input and almost none of the output, for OpenAI
chat and the Responses API usually nothing.

The metric and the audit record name a key by its fingerprint. This prints the fingerprint of a key,
where the proxy is installed (in Docker, put `docker exec shield` before it):

```bash
python -c "from llm_shield_proxy.security.key_fingerprint import get_virtual_key_id as f; print(f('sk-my-client-key'))"
```

## What It Does
The **Chargeback Meter** extracts token usage data directly from supported provider responses and emits Prometheus metrics labelled with the virtual key ID and the model. These metrics assist with internal cost allocation (chargeback), though they do not calculate exact financial costs and are not a replacement for official provider invoices.

## How It Works
When multiple internal teams share a single corporate LLM provider account, the provider's billing dashboard cannot distinguish which internal team consumed the tokens. The proxy bridges this gap.

1. **Usage Extraction:** The proxy inspects the final SSE event or non-streaming response for the usage fields of the reply's own format.
2. **Metadata Enrichment:** It counts the tokens in `llm_shield_tokens_total` under the labels `virtual_key_id`, `model` and `type` (`prompt` or `completion`).
3. **Asynchronous Emission:** The enriched metrics are placed in a bounded background queue to decouple metric generation from the latency-sensitive request path.

```mermaid
flowchart TD
    A[Final SSE Chunk w/ Usage] --> B(Metrics Interceptor)
    B --> C[Enrich with Virtual Key ID]
    C --> D(Bounded Background Queue)
    D --> E[Prometheus /metrics]
    E -.-> F[Grafana Chargeback Dashboard]
```

## Performance Profile
- **Overhead:** The background queue minimizes impact on request latency. However, extremely high concurrency can cause queue pressure, resulting in dropped metrics rather than slowed requests.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ENABLE_FINOPS_METERING` | Enables token-usage extraction and metric recording. | [View in deployment.md](/docs/deployment) |
| `METRICS_MAX_MODEL_LABELS` | Distinct `model` values per process (default `200`, `0` for no limit). | This page |
| `METRICS_MAX_VIRTUAL_KEY_LABELS` | Distinct `virtual_key_id` values per process for keys not in `VALID_VIRTUAL_KEYS` (default `500`, `0` for no limit). | This page |

### Limits on the labels
`llm_shield_tokens_total` has the labels `virtual_key_id` (a fingerprint, never the key), `model`
and `type`. A client can type any model name, and some providers send that name back, so the
labels are limited. No tokens are lost: past a limit they are counted under the value `other`.

* The first 200 model names get their own series. Later ones are counted as `model="other"`.
* A model name is cut to 128 characters. It may hold letters, digits and `. _ - : / @`, and needs
  at least one letter. Any other text, an email address, and text that starts with `sk-` is
  counted as `model="other"`, whatever the limits are set to. This includes real model ids with
  another character in them, such as `command-r+` or an id with a `#`.
* Keys in `VALID_VIRTUAL_KEYS` always keep their own series. Of the other keys (clients that
  bring a provider key of their own) the first 500 do, later ones are `virtual_key_id="other"`.
* Once 10,000 pairs of key and model have a series, a new pair is counted as `model="other"`.
  The metric then uses about 16 MB. `METRICS_MAX_MODEL_LABELS=0` removes this limit too.

The limits hold for each process and start again when it restarts.

The rule for the text cleans the label. It does not detect personal data. Text written only in
the allowed characters still shows in `/metrics`: a name such as `jane-roe`, a number after a
prefix (`SSN-123-45-6789`, `tel:4155550100`), or a key that starts with something other than `sk-`.

### The model in the audit record and in telemetry
The `FINOPS_USAGE_METERED` audit record and the opt-in usage count (`ANONYMOUS_USAGE_TRACKING`)
write the model name by the same rule: cut to 128 characters, `other` for text that is not written
like a model id, `unknown` when the reply names no model. The limits on the number of names do not
apply there, so each model id is still recorded for chargeback.

### Token counts
A count is a whole number from 0 to 100,000,000 (`12.0` is written as `12`). When a provider sends
anything else there, such as text, a negative number, a fraction or a larger number, the `FINOPS_USAGE_METERED` record and
the usage count hold `null` in that place, and `llm_shield_tokens_total` does not count it.

*Note: The FastAPI `/metrics` route can be secured using the `METRICS_BEARER_TOKEN` environment variable.*

## Implementation Details & Edge Cases
* **FinOps Stream Options:** On supported OpenAI-style endpoints, the proxy automatically injects `stream_options: {"include_usage": true}` to ensure the provider includes the usage object in the final chunk.

## FAQ

**Q: Do I need a separate database to store these metrics?**
A: No. The proxy acts as a standard Prometheus exporter. You configure your existing observability agent (Prometheus, Datadog, etc.) to scrape the proxy's `/metrics` endpoint. 

**Q: Does this meter track the tokens saved by the PII redaction engine?**
A: No. `/metrics` lists a `shield_proxy_tokens_saved_total` metric, but the proxy does not add to it. Do not use it.

## Practical Effect
This feature associates raw provider token counts with specific internal identities, enabling organizations to build granular chargeback dashboards in Grafana. It provides an estimation for internal accounting, not a perfect financial audit trail.

## Related Tests
Tests: [`tests/test_finops_meter.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_finops_meter.py).
