# Anthropic Adapter Implementation

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **Anthropic Adapter Implementation** provides translation between a documented subset of OpenAI-style chat fields and the Anthropic Messages API. This allows applications built for OpenAI to interface with Anthropic models without requiring an Anthropic-specific SDK. It is a structural adapter, not a semantic translator; it does not change the model's underlying behavior.

## How It Works
Anthropic's Messages API and OpenAI's Chat API use different JSON structures. The proxy translates requests on the fly:

1. **System Messages:** The adapter moves OpenAI-style `system` role messages to Anthropic's top-level `system` field.
2. **Role Sequencing:** Anthropic strictly requires alternating `user` and `assistant` roles. The adapter merges consecutive messages of the same role using newline separators to satisfy this constraint.
3. **Streaming Events:** For a client of the OpenAI API, the adapter rebuilds Anthropic's event stream as a Chat Completions stream: events without names, a first chunk with `role: "assistant"`, text as `delta.content`, thinking as `delta.reasoning_content`, `tool_use` blocks as `delta.tool_calls` numbered from 0 with their `id` and `name` in the first chunk, `stop_reason` mapped to `finish_reason` (`end_turn`, `stop_sequence` and `pause_turn` to `stop`, `max_tokens` to `length`, `tool_use` to `tool_calls`, `refusal` to `content_filter`), a usage chunk when the request set `stream_options.include_usage`, and `data: [DONE]` after `message_stop`. Server and MCP tool blocks, citations, signatures and pings have no Chat Completions form and are left out. An Anthropic `error` event becomes `data: {"error": {...}}`. A stream that ends before `message_stop` gets no `[DONE]`. A client of the Anthropic Messages API (one that calls `/v1/messages`, such as an Anthropic SDK) gets Anthropic events back unchanged in shape, with its values restored inside them, whichever upstream answered. Each event keeps its own `event:` line.

```mermaid
flowchart TD
    A[OpenAI Messages Array] --> B(Anthropic Adapter)
    B --> C(Extract System Roles)
    B --> D(Merge Consecutive Users)
    C --> E[Anthropic Request Schema]
    D --> E
```

## Anthropic clients are not translated

A client that calls the Anthropic Messages API (`/v1/messages` or
`/v1/messages/count_tokens`, such as an Anthropic SDK or a coding agent built on one)
already speaks Anthropic's format. When the request goes to Anthropic, the proxy does not
run the adapter:

- The request keeps its shape: `system` as a string or as blocks, `tools`, `tool_choice`,
  `thinking`, `tool_use` and `tool_result` blocks, images and documents. Every text field
  in it is redacted as usual. Images and other media go through unchanged.
- It goes to the path the client called, so `count_tokens` reaches `count_tokens`.
- The client's `anthropic-version` and `anthropic-beta` headers reach Anthropic.
  `ANTHROPIC_API_VERSION` is used only when the client sends no `anthropic-version`.
- The reply comes back in Anthropic's shape, JSON and streamed, with the caller's values
  restored (see [Reply Field Coverage](/docs/features/data-protection-pii-redaction/reply-field-coverage)).
- With the canary tripwire on, the canary is added to `system`, never as a message.
- Anthropic checks a `thinking` block sent back in a later turn against its signature. The
  client holds the restored text, and the proxy redacts it again on the way out. Send one
  `X-Session-ID` per conversation: a value then gets the same placeholder in every turn, and
  the block reaches Anthropic exactly as the model wrote it. Without a session, the
  placeholders of a later turn can be numbered differently, and Anthropic can refuse the
  block.

The adapter below applies only to OpenAI-format clients routed to Anthropic.

## Performance Profile
- **Overhead:** The translation occurs in-memory. It introduces minor CPU allocations for string manipulation and JSON reconstruction.

## Configuration Flags
The adapter engages automatically when the proxy detects an Anthropic target URL.

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ANTHROPIC_API_VERSION` | The `anthropic-version` header sent upstream for an OpenAI client routed to Anthropic, and for an Anthropic client that sends none (Default: `2023-06-01`). | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Tool Calling Mapping:** The adapter translates message text only. It does not translate `tools`, tool calls, tool results or images in an OpenAI-format request, so an OpenAI client routed to Anthropic cannot use tools. Use an Anthropic client for tool use; its requests are not translated (see above).

## FAQ

**Q: Can I use Claude 3.5 Sonnet directly from my existing OpenAI SDK?**
A: Yes, for the supported text-focused subset. However, you must thoroughly test all edge cases-especially tool calling and streaming behaviors-because the proxy adapter is not a flawless 1:1 compatibility layer.

**Q: Does Anthropic's SSE stream break the sliding-window buffer?**
A: No. The adapter normalizes the incoming Anthropic events into a standard structure *before* they hit the rehydration buffer, ensuring PII redaction rules still apply correctly.

## Practical Effect
This adapter translates a specific, documented subset of OpenAI request/response structures into Anthropic structures. It may merge messages or reorganize system content, which can subtly alter prompt semantics.

## Related Tests
Tests: [`tests/test_provider_adapters.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_provider_adapters.py).
