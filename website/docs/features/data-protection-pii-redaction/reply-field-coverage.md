# Reply Field Coverage

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does

When a model repeats a placeholder such as `[EMAIL_1]`, the proxy puts the caller's own
value back before the reply reaches the client. This page lists the reply fields where
that happens, for each API shape.

The same rules apply to every field:

- Only values the caller sent in the same session (same virtual key and `X-Session-ID`)
  come back. A placeholder the session never created stays as text.
- One-way values stay hidden. Values the proxy redacts one-way (`system`,
  `instructions` and tool descriptions) are never restored.
- Sealed data is never changed: encrypted reasoning, thinking signatures and similar
  fields go back exactly as the provider sent them.
- In a stream, a placeholder split across two events is put back together before it is
  restored. Text held back for that reason leaves inside the same field, before the event
  that ends it.
- With `ENABLE_RESPONSE_PII_REDACTION=true`, values the model produced are redacted
  first, then the caller's values are restored. A restored value is not redacted again.
- A reply or event that cannot be parsed is passed on as received, without restoring.

## OpenAI Responses API

| Reply | Restored fields |
| :--- | :--- |
| JSON | `output[]`: message `output_text` text and `refusal`, `function_call` and MCP `arguments` (escaped as JSON), `custom_tool_call` input, reasoning `summary` and `content` text, and the text of other output items. Also `output_text` when present. |
| Stream | Deltas of `response.output_text`, `response.refusal`, `response.reasoning_summary_text`, `response.reasoning_text`, `response.function_call_arguments`, `response.mcp_call_arguments`, `response.custom_tool_call_input` and `response.code_interpreter_call_code`. The matching `.done` events, `response.output_item.done`, `response.content_part.done` and the response carried by `response.completed`. |

Not changed: identifiers, `name`, `status`, `logprobs` and `encrypted_content`.

Each streamed event keeps its own `event:` header and its `sequence_number`. When a
channel's last delta holds back text, that delta is sent when the next event arrives,
with the held text added to it. In the rare case that another event comes between the
last delta and the channel's `.done` event, the held text is sent as one extra delta
event of the same channel, with the `sequence_number` of the `.done` event.

## Gemini

| Reply | Restored fields |
| :--- | :--- |
| `generateContent` | `candidates[].content.parts[]`: `text` (answer and thought text), `functionCall.args`, `executableCode.code`, `codeExecutionResult.output`. |
| `streamGenerateContent?alt=sse` | The same fields, in every event. Answer text and thought text are each restored across events. |
| `streamGenerateContent` without `alt=sse` | The same fields, in every element of the JSON array, restored across elements. |

Not changed: `thoughtSignature`, function names, usage and metadata.

The proxy forwards one query parameter, `alt=sse`, and only on `streamGenerateContent`.
No other query parameter reaches the provider: a `key` parameter is dropped, so send
the key in the `x-goog-api-key` header. In a stream, text still held back when a
candidate finishes leaves in the event that carries its `finishReason`. If the stream ends
without one, the held text leaves in one last event.
