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

To keep placeholders in every reply, use a one-way masking mode
(`X-Shield-Masking-Mode: SCRUB` or `HMAC`, where `ALLOWED_MASKING_MODES` permits it). Those
modes never restore.

## OpenAI Chat Completions

| Reply | Restored fields |
| :--- | :--- |
| JSON | `choices[].message`: `content`, `refusal`, `audio.transcript`, `tool_calls[].function.arguments` and legacy `function_call.arguments` (escaped as JSON), `reasoning_content`, `reasoning`, `reasoning_details[].text` and `.summary`. Legacy completions: `choices[].text`. |
| Stream | The same fields in `choices[].delta`, each restored across events. |

Not changed: `audio.data` and other audio fields, and encrypted `reasoning_details` entries.

## Anthropic Messages API

| Reply | Restored fields |
| :--- | :--- |
| JSON | `content[]`: `text` and its `citations[].cited_text`, `thinking`, and the `input` of `tool_use`, `server_tool_use` and `mcp_tool_use` blocks. |
| Stream | `text_delta`, `thinking_delta` and `input_json_delta` (of every tool block), each restored across events, and `citations_delta` citations. |

Not changed: thinking `signature`, `redacted_thinking` data, and the results of server and
MCP tools.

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
