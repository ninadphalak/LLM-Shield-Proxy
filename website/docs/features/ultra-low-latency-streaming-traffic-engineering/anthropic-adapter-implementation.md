# Anthropic Adapter Implementation

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **Anthropic Adapter Implementation** provides translation between a documented subset of OpenAI-style chat fields and the Anthropic Messages API. This allows applications built for OpenAI to interface with Anthropic models without requiring an Anthropic-specific SDK. It is a structural adapter, not a semantic translator; it does not change the model's underlying behavior.

## How It Works
Anthropic's Messages API and OpenAI's Chat API use different JSON structures. The proxy translates requests on the fly:

1. **System Messages:** The adapter moves OpenAI-style `system` role messages to Anthropic's top-level `system` field.
2. **Tools:** Function tools, `tool_choice`, an assistant message's `tool_calls` and `tool` messages are translated into Anthropic `tools`, `tool_choice`, `tool_use` blocks and `tool_result` blocks. A reply's `tool_use` blocks come back as `tool_calls`, streamed or not. See Tools below.
3. **Role Sequencing:** Anthropic strictly requires alternating `user` and `assistant` roles. The adapter merges consecutive messages of the same role using newline separators to satisfy this constraint.
4. **Streaming Events:** For a client of the OpenAI API, the adapter converts Anthropic's SSE stream back into OpenAI chunks: `message_start` becomes the first chunk with the assistant role, text deltas become `choices[0].delta.content`, tool input becomes `choices[0].delta.tool_calls`, and `message_delta` becomes the chunk that carries `finish_reason`. The stream ends with `data: [DONE]`. No Anthropic `event:` header and no Anthropic-shaped event reaches the client, except an `error` event, which keeps its body so the client's SDK raises it. A client of the Anthropic Messages API (one that calls `/v1/messages`, such as an Anthropic SDK) gets Anthropic events back unchanged in shape, with its values restored inside them, whichever upstream answered. Each event keeps its own `event:` line.

```mermaid
flowchart TD
    A[OpenAI Messages Array] --> B(Anthropic Adapter)
    B --> C(Extract System Roles)
    B --> D(Merge Consecutive Users)
    C --> E[Anthropic Request Schema]
    D --> E
```

## Performance Profile
- **Overhead:** The translation occurs in-memory. It introduces minor CPU allocations for string manipulation and JSON reconstruction.

## Configuration Flags
The adapter engages automatically when the proxy detects an Anthropic target URL and the client called a `chat/completions` path. A client that already speaks the Messages API (a `/v1/messages` or `/v1/messages/count_tokens` call, as the Anthropic SDKs and coding agents make) is not converted: its body goes up as it came, after redaction, and its reply keeps the Anthropic shape, with values restored. A bearer credential moves into `x-api-key`, and `ANTHROPIC_API_VERSION` fills in `anthropic-version` only when the client did not send one.

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ANTHROPIC_API_VERSION` | Sets the `anthropic-version` HTTP header sent upstream on a converted request, and on a native request that has none (Default: `2023-06-01`). | [View in deployment.md](/docs/deployment) |
| `ANTHROPIC_ADAPTER_ALL_ROUTES` | Default `False`. `True` converts every request bound for an Anthropic host and answers in the OpenAI shape, as 1.8.0 did. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Tools:** These are translated, both ways.

  | OpenAI request | Anthropic request |
  | :--- | :--- |
  | `tools` entry of type `function` (and the older `functions`) | `tools` entry: `name`, `description`, `parameters` as `input_schema` |
  | `tool_choice`: `auto`, `none`, `required`, a named function (and the older `function_call`) | `tool_choice`: `auto`, `none`, `any`, `tool` with that name |
  | `parallel_tool_calls: false` | `disable_parallel_tool_use: true` on the tool choice |
  | assistant `tool_calls` (and the older `function_call`) | `tool_use` blocks after the message's text, `arguments` parsed into `input` |
  | `tool` message (and the older `function` message) | `tool_result` block with the call's id, in the next user turn, before any text |

  In the reply, each `tool_use` block becomes a `tool_calls` entry whose `arguments` is its `input` as JSON text, and `stop_reason` `tool_use` becomes `finish_reason` `tool_calls`. A reply with tool calls and no text has `content: null`, as OpenAI sends it. `max_tokens` becomes `length` and `stop_sequence` becomes `stop`.

  Redaction runs before the conversion, so tool arguments, tool results and the values in tool schemas go up redacted. Values are restored in the reply before it is converted back, so `arguments` carries the caller's own values, escaped for JSON. In a stream, tool input is restored as it arrives, in a window of its own per call.

  A tool that is not a function tool, such as a `custom` tool with free-form input, has no Anthropic form and is left out. The proxy logs one warning per process when that happens. The warning holds no request text. A tool call whose `arguments` is not a JSON object, a tool call with no id or name, or a `tool` message with no `tool_call_id` is refused with HTTP 400 and a message that names the problem, not a value.
* **Images are not translated:** Only the text parts of a message are kept. Image parts are dropped.
* **When a request is converted:** a native `/v1/messages` request is not converted and keeps every Anthropic field (with `ANTHROPIC_ADAPTER_ALL_ROUTES` off, the default). An upstream that serves Claude through an OpenAI-compatible API, such as a gateway, takes the request unconverted. The proxy converts a `chat/completions` request when it carries `X-Shield-Provider: anthropic`, when it is bound for an Anthropic host with a Claude model name, or when `DEFAULT_UPSTREAM_PROVIDER` is `anthropic`. For a gateway, keep `DEFAULT_UPSTREAM_PROVIDER` at `openai`. To send one request unconverted, add `X-Shield-Provider: openai`: the proxy then forwards it in the OpenAI format, tools included, to the configured upstream. Check that the upstream accepts that format and your credential.

## FAQ

**Q: Can I use Claude 3.5 Sonnet directly from my existing OpenAI SDK?**
A: Yes, for text and function tools, streamed or not. Images are not translated (see above), and nor are settings the adapter does not list, such as `stop`, `response_format` or `reasoning_effort`. Test error handling too: the adapter is not a 1:1 compatibility layer.

**Q: Does Anthropic's SSE stream break the sliding-window buffer?**
A: No. The adapter normalizes the incoming Anthropic events into a standard structure *before* they hit the rehydration buffer, ensuring PII redaction rules still apply correctly.

## Practical Effect
This adapter translates a specific, documented subset of OpenAI request/response structures into Anthropic structures. It may merge messages or reorganize system content, which can subtly alter prompt semantics.

## Related Tests
Tests: [`tests/test_provider_adapters.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_provider_adapters.py), [`tests/test_converted_claude_requests_with_tools.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_converted_claude_requests_with_tools.py).
