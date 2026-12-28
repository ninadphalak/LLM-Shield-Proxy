# Automatic FinOps `stream_options` Injection

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
**Automatic FinOps `stream_options` Injection** ensures that streaming requests return usage data (token counts) by automatically mutating the outbound JSON payload. This enables the proxy to record Prometheus billing metrics even when the client application forgets to request them.

## How It Works
By default, the OpenAI API does not return `prompt_tokens` and `completion_tokens` statistics on SSE streaming requests unless explicitly instructed to do so.

1. **Request Interception:** The proxy detects when an inbound payload requests a stream (`stream: true`).
2. **FinOps Injection:** If FinOps metering is enabled and the request path ends in `completions` (OpenAI chat or legacy completions), the proxy injects `stream_options: {"include_usage": true}` into the JSON body before forwarding it upstream. Other routes, such as `/v1/messages` and `/v1/responses`, are forwarded without it, because those APIs do not define `include_usage`.
3. **Usage Extraction:** When the final SSE event arrives containing the `usage` object, the proxy extracts it and routes it to the asynchronous metrics queue.
4. **What the client sees:** A client that did not ask for usage gets the stream the provider would have sent it without the field. The proxy reads the usage chunk (`choices: []`) for metering and does not send it on, and it removes the `"usage": null` the provider adds to each chunk that carries choices. So a loop that reads `chunk.choices[0]` on every chunk, as in OpenAI's quickstart, works through the proxy as it does against the provider. A client that sends `stream_options: {"include_usage": true}` gets the usage chunk as the provider sends it.

```mermaid
flowchart LR
    A[Client Request: stream=True] --> B(Proxy Interceptor)
    B --> C[Inject stream_options]
    C --> D[Egress to OpenAI]
    D -.-> E[Final SSE Chunk w/ Usage]
    E --> F[Prometheus Chargeback Meter]
```

## Performance Profile
- **Overhead:** Mutating the JSON request and parsing the final response chunk requires minor CPU allocations. 

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ENABLE_FINOPS_METERING` | Toggles the automatic injection and metrics collection. | [View in deployment.md](/docs/deployment) |
| `FINOPS_STREAM_OPTIONS_ALL_ROUTES` | Default `False`. `True` injects the field on every streamed JSON request, as 1.8.0 did. | [View in deployment.md](/docs/deployment) |
| `FINOPS_STREAM_USAGE_TO_ALL_CLIENTS` | Default `False`. `True` sends the usage chunk to every streaming client, also to one that did not ask for it, as earlier releases did. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Non-Destructive Merge:** If the client application already explicitly provides a `stream_options` dictionary, the proxy safely merges the dictionaries to ensure `include_usage` is true without overwriting other user-defined parameters.
* **Which client asked:** A client asked for usage when its own request has `stream_options.include_usage` set to true. A request with `include_usage: false`, or with no `stream_options`, did not ask: the provider is sent `true` for metering, and the client gets no usage.
* **Usage on other chunks is kept:** Some providers put `usage` on the chunk that carries `finish_reason`, or send a chunk with `choices: []` for another reason (Azure OpenAI's `prompt_filter_results`). Only a chunk with `choices: []`, a `usage` object and no field beyond the standard chunk fields (`id`, `object`, `created`, `model`, `system_fingerprint`, `service_tier`, `obfuscation`) is kept from the client. Every other chunk is sent on as before.
* **Other routes keep the client's value:** On a route other than a completions path, a `stream_options` object the client sent is forwarded unchanged. A client can still ask a provider for usage itself.
* **What metering counts:** OpenAI chat and legacy completions, embeddings, the Responses API, Anthropic Messages (also chat converted for Anthropic), Gemini `generateContent` and Ollama `/api/chat` and `/api/generate`, streamed or not. Only OpenAI completions need `stream_options` for that. Input that Anthropic reports as read from or written to its cache is counted in full as `prompt`, and Gemini thinking tokens as `completion`, so the figure is not a cost.
* **What metering does not count:** Ollama and Gemini embeddings, Claude on Vertex AI, Bedrock's own routes, a Responses API reply fetched later with GET (background mode), and the tokens Anthropic spends on compacting a conversation on its side. Through the Envoy listener, only streamed OpenAI and Anthropic replies are counted.
* **A stream that ends early** counts what the provider had reported until then, for example when you press Esc in Claude Code. For Anthropic that is the input and almost none of the output. For OpenAI chat and the Responses API it is usually nothing.

## FAQ

**Q: Why don't I just have my developers add `stream_options` in their code?**
A: You can. However, relying on client applications leads to configuration drift. Centralizing this injection at the proxy level guarantees consistent telemetry across the entire organization.

**Q: Do I get billed for the tokens used by synthetic/masked PII names?**
A: Token counts are dictated by the upstream provider's tokenizer and the size of the substituted text. You must validate the exact structural differences before asserting cost savings.

## Practical Effect
For supported OpenAI-style requests, the proxy automatically ensures the upstream provider returns token usage statistics, regardless of client configuration. The client receives the usage only when it asked for it.

## Related Tests
Tests: [`tests/test_finops_meter.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_finops_meter.py), [`tests/test_chat_stream_keeps_the_client_shape.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_chat_stream_keeps_the_client_shape.py).
