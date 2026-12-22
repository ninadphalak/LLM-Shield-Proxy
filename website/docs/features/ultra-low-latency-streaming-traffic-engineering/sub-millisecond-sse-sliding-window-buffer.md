# SSE Sliding-Window Buffer

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
The **SSE Sliding-Window Buffer** prevents sensitive data leakage when streaming chunks split a PII token (e.g., `[EMAIL_1]`) across two separate network events. 

## How It Works
If a streaming payload is evaluated chunk-by-chunk without context, a split token like `[PER` and `SON_1]` will evade detection. Conversely, buffering the entire response defeats the purpose of streaming. The sliding window bridges this gap.

1. **Event Processing:** The proxy processes supported `data:` payloads as they arrive via Server-Sent Events (SSE).
2. **Mathematical Overlap Retention:** The buffer evaluates the current chunk, but holds back a trailing overlap equal to `max_token_length - 1`. 
3. **Split-Token Handling:** By holding the end of one chunk, the buffer can successfully identify and de-mask a token that is completed by the arrival of the next chunk.
4. **Bounded Release:** Content outside the lookahead window is yielded downstream. The buffer coalesces small chunks up to `MAX_SSE_LINE_LENGTH` before emitting them, ensuring the downstream client receives well-formed data without memory ballooning.
5. **End of a choice:** On chat and legacy completions, the text a choice still holds (its content, reasoning and tool-call arguments) goes out inside the chunk that carries that choice's `finish_reason`. A client that builds the message from the chunks, such as openai-python's `chat.completions.stream()` helper, then has the whole text when the choice finishes. A stream that ends without a `finish_reason` gets the held text in one more chunk at the end, with the provider's `id`, `object`, `created` and `model`. If the finishing chunk carries a field in another shape, such as `content` as a list of content parts, the held text of that field also goes out at the end. Text a provider sends for a choice after that choice's `finish_reason` is not joined to the held text: a stand-in split across the finish reaches the client as the stand-in, not as the original value.

```mermaid
flowchart LR
    A[Upstream SSE Chunk: 'Mich'] --> B(Sliding Window Buffer)
    B --> C{Partial Match?}
    C -->|Yes| D[Hold Chunk in Memory]
    E[Next Chunk: 'ael'] --> B
    D --> F[Concatenate: 'Michael']
    F --> G[De-Mask: 'John']
    G --> H[Egress to Client]
```

## Performance Profile
- **Overhead:** The buffer operates as an asynchronous Python generator. Parsing, allocating strings, and managing the window introduces measurable latency, though it avoids synchronous network I/O blocking.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `MAX_SSE_LINE_LENGTH` | Bounds the unparsed input accumulator and output-coalescing target. | [View in deployment.md](/docs/deployment) |
| `MAX_PAYLOAD_SIZE_BYTES` | Bounds the total accepted request data and absolute output limits. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Expansion and Failure:** If a de-masked value is significantly longer than its synthetic replacement, the rehydrated line might exceed the `MAX_SSE_LINE_LENGTH`. If it exceeds the absolute `MAX_PAYLOAD_SIZE_BYTES` limit, the proxy will forcefully terminate the stream to prevent memory exhaustion.
* **Non-Latin Streaming:** The implementation handles ASCII/CJK boundaries, but it is not a complete Unicode word-segmentation engine. You must test corpus-specific scripts and combining marks.

## FAQ

**Q: Do I need to change my frontend code to support this streaming?**
A: No, the proxy emits standard OpenAI-style SSE framing. However, custom protocols, client library quirks, or malformed events require integration testing.

**Q: What happens if the upstream provider sends malformed SSE JSON?**
A: Each `data:` line is read on its own, and NaN or Infinity is read as `null`. A line that still is not JSON is not repaired. Its placeholders are restored, its text is scanned when `ENABLE_RESPONSE_PII_REDACTION` is on, and it is sent on at once as one line. An event written over several `data:` lines is handled that way line by line.

**Q: What happens if the provider answers a stream request with one JSON body?**
A: The body is handled as a reply that is not streamed: placeholders are restored, response redaction and the canary check apply, and the client gets it with the provider's status and content type. In a real stream, a comment or any other line that is not a `data:`, `event:`, `id:` or `retry:` line is restored and scanned as text.

**Q: What happens to `logprobs`?**
A: They repeat the text token by token. An event whose text the proxy changed or partly holds back loses its token list. With `ENABLE_RESPONSE_PII_REDACTION` on, no streamed event carries one.

## Practical Effect
This feature safely rehydrates masked PII on streaming responses without waiting for the entire generation to finish. It preserves incremental streaming delivery while ensuring split tokens do not bypass redaction rules.

## Related Tests
Tests: [`tests/test_streaming.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_streaming.py), [`tests/test_stream_events_that_do_not_parse.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_stream_events_that_do_not_parse.py), [`tests/test_replies_that_are_not_a_stream.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_replies_that_are_not_a_stream.py), [`tests/test_logprobs_follow_the_text.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_logprobs_follow_the_text.py).
