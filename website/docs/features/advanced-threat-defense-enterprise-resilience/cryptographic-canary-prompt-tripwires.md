# Prompt Correlation Markers

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
This feature inserts a synthetic marker (a canary token) into the model's context and monitors the response stream for that exact marker. If the marker is detected in the output, it acts as an investigation signal and stops forwarding subsequent chunks. It does not prevent prompt injection or recall bytes that have already been emitted. It is off by default.

## How It Works
A literal output scan cannot prevent prompt injection outright. Instead, this feature looks for a specific configured marker that should not appear in normal model output:

1. **Marker Insertion:** The proxy adds the marker (`[SHIELD_TRIPWIRE_...]`, or your own `CANARY_TOKEN`) to the system prompt.
   On an OpenAI chat request it goes at the end of the first message when that is a system message with text content, and otherwise in a new system message at the start. When the request is converted for Anthropic, the adapter moves it into the `system` field.
   On an Anthropic Messages request (`/v1/messages` or `/v1/messages/count_tokens`) it goes at the end of the top-level `system` prompt: a string grows, a list of blocks gets one more text block, and a request with no system prompt gets one. It is never added to `messages`, because that API accepts only `user` and `assistant` there.
2. **Response Scan:** The proxy looks for the marker in the text the client will read: the reply as it arrives, and the same text with its JSON escapes decoded once. JSON can write any character as an escape such as `\u005b`, and a field such as tool-call arguments holds JSON text that the client parses again, so a marker written either way is found. The check covers:
   - streamed replies: every text channel (content, tool-call arguments, Anthropic `text_delta`, `thinking_delta` and `input_json_delta`), with the marker cut across chunks at any point, and any other field of an event that contains an escape;
   - non-streamed replies of any shape, keys and values;
   - replies that are not one JSON document, such as JSON lines: each line is read as JSON when it parses, and as text when it does not;
   - replies to `GET` and `DELETE` requests, such as a stored response retrieved later.

   A reply is read this way only when its content type can hold text a model wrote: JSON, JSON lines, `text/*`, or no content type. A file download with another content type (an octet stream, audio, an image, a PDF, an archive) is not read.

   In a stream, text that could begin the marker, written plainly or as an escape, is held back until the next chunk shows whether it is the marker.
3. **Stream Termination:** If the canary token is detected, the proxy immediately stops forwarding any further chunks and closes the affected stream. Bytes that have already been sent to the client cannot be recalled. A non-streamed reply that holds the marker is answered with HTTP 403 instead. Both write a tripwire audit record, whatever `SHIELD_FAILURE_MODE` says.

```mermaid
flowchart TD
    A[Inject Canary Token] --> B(Forward to LLM)
    B -.-> C[SSE Stream Returns Canary]
    C --> D(Tripwire Triggered)
    D --> E[GeneratorExit Socket Drop]
    D --> F[Emit SIEM Alert]
```

## Performance Profile
- **Overhead:** This feature introduces overhead for marker generation, prompt modification, response scanning, and alerting. Latency, token costs, and false positives should be measured against your specific provider.

## Configuration Flags

| Environment Variable | Description | Linked Guide |
| :--- | :--- | :--- |
| `ENABLE_CANARY_TRIPWIRE` | Turns the tripwire on (default `false`). It can be set per role. | [View in POLICIES.md](/docs/policies) |
| `SHIELD_WATERMARK_SECRET` | Required when `ENABLE_CANARY_TRIPWIRE` is on: without it the proxy does not start. It keys the invisible watermark that follows the marker. | [View in deployment.md](/docs/deployment) |
| `CANARY_TOKEN` | The marker itself. Unset, the proxy makes a random one at start-up. | [View in deployment.md](/docs/deployment) |

## Implementation Details & Edge Cases
* **Termination Boundary:** A match stops later chunks on the supported generator path. Earlier chunks and buffered intermediaries are outside that control.
* **Evasion:** The scanner detects the exact marker, written plainly or with JSON escapes. Any other encoding or transformation by the model, such as base64, added spaces or translation, evades detection.
* **Large text replies:** In a reply that is not one JSON document, the proxy parses at most 4,096 lines, and at most 16 MiB of them, as JSON; only lines that contain a backslash and open a JSON value count. Past that, only the whole-text check applies, so a marker escaped inside JSON text (such as tool-call arguments) in a later line is not seen.
* **Audit Path:** A match can emit configured audit or telemetry metadata. Alert latency and retention depend on your enabled audit transport and downstream SIEM system.

## FAQ

**Q: Is the canary token the same for every request?**
A: Yes, within one process. If `CANARY_TOKEN` is not set, each process makes a random token at startup and uses it until it stops. The invisible watermark after the marker does differ: it is made from `SHIELD_WATERMARK_SECRET`, the key, the session and the time.

**Q: Can this stop "jailbreaks" (e.g., DAN)?**
A: No. It only detects the configured marker when that marker survives intact in the inspected output. It can miss transformed content and does not prevent the model from generating other sensitive text.

## Practical Effect
This feature acts as a tripwire. It places a synthetic marker in the context and scans for it in the response. A match triggers an alert and halts the stream, but it can be triggered accidentally, evaded by transformation, or detected only after earlier bytes have already leaked.

## Related Tests
Tests: [`tests/test_security_hardening.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_security_hardening.py), [`tests/test_canary_sees_decoded_text.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_canary_sees_decoded_text.py), [`tests/test_canary_sees_decoded_stream_text.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_canary_sees_decoded_stream_text.py).
