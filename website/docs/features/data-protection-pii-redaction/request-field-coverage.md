# Request Field Coverage

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does

Redaction walks every field a request carries, not only the chat fields. The proxy
forwards each field it receives, so any field left unwalked is sent to the provider
as the caller wrote it.

Two groups are handled differently:

- **Known shapes**, walked by structure: `messages` (string and multimodal content,
  participant `name`, `tool_calls` and legacy `function_call` arguments), `prompt`,
  `system` (string or content blocks), `input` (string, string array, or Responses
  API items including `function_call` arguments and `function_call_output` output),
  `instructions`, and the tool definitions in `tools` and legacy `functions`.
- **Everything else**, walked generically: `metadata`, `user`, `response_format`,
  and any provider-specific or unrecognised field.

## Tool Definitions

A tool's `description`, and the `description` and `title` of every schema inside it,
are text the caller wrote once and sends with every request. Callers do put names and
addresses in them. They are redacted on every request, whatever
`ENABLE_DEEP_PAYLOAD_REDACTION` says.

Values redacted out of that text are **not restored** into the reply. If the model
repeats the placeholder, the client receives the placeholder. The exception is a value
the caller also sent on a restorable path, such as their own message: restoring it
discloses nothing the caller did not send, and it keeps a single placeholder for a
single value.

Values the model can send back as tool arguments stay restorable: `enum`, `const`,
`default` and `examples`. Tool arguments are rehydrated, so the application still
receives a value its schema allows.

## What Is Never Rewritten

Some values carry structure rather than prose. Rewriting one does not protect anybody
and can break the request: a tool stops routing, a schema stops validating, a model
name stops resolving.

Built-in protected keys: `model`, `type`, `role`, `format`, `object`, `index`,
`finish_reason`, `$ref`, `$schema`, `mime_type`, `encoding_format`. Inside `enum`,
`const`, `default` and `examples` these are only field names, so they are walked there.

Add your own with `PAYLOAD_PROTECTED_KEYS` globally, or `payload_skip_keys` per role
in [`policies.yaml`](/docs/policies). JSON is schemaless, so a deployment's own field
names cannot be known in advance; naming them is how you declare them. Sibling fields
are still walked.

## Blobs

A blob is a base64 `data:` URI, or a string longer than `PAYLOAD_MAX_REDACT_STRING_LENGTH`
(default 8192) that behaves like encoded binary, in a field not known to hold media. A text
detector cannot match inside one, and scanning one costs more than the rest of the
payload combined, so only its first and last 256 characters are inspected.

Being made of base64 characters is not enough: digits, dashes and line breaks are base64
characters too, so a column of card numbers, SSNs or phone numbers one per line would
qualify. A long string is a blob only when all of these hold:

- it uses one base64 alphabet (standard or URL-safe) throughout, padding only at the end;
- it has both upper and lower case letters, and at most 30 percent digits (encoded random
  bytes are about 16 percent digits);
- if it is wrapped, every line but the last has the same length, at least 40 and a multiple
  of 4 (MIME and PEM use 64 or 76);
- its length is a valid base64 length, and windows from its start, middle and end decode,
  to bytes of which at most 75 percent are printable text.

Anything that fails one of these is text and is scanned in full. So base64 of plain text
(a CSV encoded as base64) is scanned too; its own encoded runs then get the detector's
bounded base64 decoding. Still treated as blobs: images, PDFs, archives and other binary
files in base64, and any base64 `data:` URI.

Text is never a blob. Message text in every provider shape, tool-call arguments (Anthropic
`tool_use.input`, OpenAI `function.arguments`, Responses `function_call.arguments`, Gemini
`functionCall.args`, Bedrock `toolUse.input`), tool results, reasoning and tool definitions
are scanned in full whatever their length. A `data:` string that is not base64
(`data:,some text`) is text too.

Media in fields known to hold it (`image_url`, `input_audio`, `file`, a base64, URL or file
`source`) goes out unchanged and is not a blob.

`UNMAPPED_BLOB_POLICY` decides what happens to a blob:

| Value | Behaviour |
| :--- | :--- |
| `skip` | Forwards it silently. |
| `warn` (default) | Forwards it and writes an `UNMAPPED_BLOB_FORWARDED` audit record naming the JSON path and byte size. |
| `block` | Rejects the request with `HTTP 413`, naming the same path in the error. |

Roll out on `warn`, add the paths the audit trail reports to that role's
`payload_skip_keys`, then move to `block`. Both this setting and the ceiling are
overridable per virtual key.

## Scan budget

Scanning text in full is bounded per request by `PAYLOAD_MAX_SCAN_CHARS` (default
10485760, the same as the default body limit). It counts the characters of request text
the request passes through the detectors, on every route that scans request text. They
are counted as the detectors see them: after Unicode normalization, which some
compatibility characters lengthen, and once per scan, so a value the walk checks before
it redacts it (a single-case base64 value in a media field) counts twice. With the
defaults, a body the size limit admits is refused only in those two cases. The routes
are:

- the provider routes, for `POST` and every other method, with a JSON body or, under
  `FAIL_OPEN`, a plain-text one, including the stateless JSON-RPC branch;
- `/v1/guard/redact`, which `GUARD_MAX_TOTAL_TEXT_CHARS` also bounds: the lower of the
  two decides, and the guard's own limit is checked first;
- `/v1/mcp`, where a batch is checked as a whole before its first call is forwarded;
- the Envoy `ext_proc` listener, one request body at a time.

A request with more text than that is rejected with `HTTP 413` and type
`scan_budget_exceeded`, and nothing is forwarded. `SHIELD_FAILURE_MODE=FAIL_OPEN` does
not change that. Its fallback pass scans the request's JSON again as one text, with a
budget of its own of the same size, so a body whose JSON is longer than the budget is
refused, not forwarded.

Not counted, because it is not request text: what is scanned on the way back. That is
the provider's reply (a streamed reply is bounded per line by `MAX_SSE_LINE_LENGTH`; a
non-streamed one is as long as the provider makes it), the first 2048 characters of an
upstream error message, and an upstream MCP server's result. The offline
`llm-shield-proxy assess` command counts each record on its own.

Lower it to bound the CPU time one request can cost: text costs roughly 0.3 to 0.7 s
per MB to scan, depending on how dense the matches are.

## Cost

Walking text costs roughly 0.1 to 0.7 ms on a chat payload. A long tool argument costs
what its length costs: about 3.4 ms for 12 KB and 0.27 s for 1 MB. Raising
`PAYLOAD_MAX_REDACT_STRING_LENGTH` past your largest attachment is the change that
matters: a 1 MB blob in an unclaimed field goes from 0.25 ms to 8.35 ms, because the
walk then scans base64 that can never match.

Measure it on your own payload shapes:

```bash
python benchmarks/payload_walk_latency.py --turns 200 --image-mb 4
```

The `blob cost` column is what raising the ceiling would cost. These are local
microbenchmarks. They exclude network, TLS and model time, so use them to compare
settings against each other rather than as an end-to-end latency figure.

## Limitations

- Only text is redacted. Images, audio and other binary parts pass through untouched.
- Deep walking can be disabled with `ENABLE_DEEP_PAYLOAD_REDACTION=false`, which
  restores the older behaviour and lets unrecognised fields reach the provider
  unredacted.
- A protected or skipped key is not inspected at all. Declaring a field that does
  carry personal data will send that data to the provider.

## Related Implementation & Tests

- `llm_shield_proxy/engines/pii_engine.py` (`redact_payload`, `_deep_redact`)
- `benchmarks/payload_walk_latency.py`
- `tests/test_pii_engine.py`
- `tests/test_tool_definition_redaction.py`
