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
- **Other providers' message text**, walked generically but always: Gemini `contents`,
  `systemInstruction` (or `system_instruction`), embedding `content` and `requests`; Cohere
  `message`, `chat_history`, `preamble`, `documents`, `texts` and `query`; Bedrock's native
  `inputText`. Gemini `inlineData` parts are media and go out unchanged.
- **Everything else**, walked generically: `metadata`, `user`, `response_format`,
  and any provider-specific or unrecognised field.

Values redacted out of `system`, `instructions`, a system or developer turn, Gemini
`systemInstruction` and Cohere `preamble` are **not restored** into the reply: they are the
application's text, not the caller's. Before 1.8.0 values from `systemInstruction` and
`preamble` were restored.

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

A blob is a base64 `data:` URI whose payload encodes binary, or a string longer than `PAYLOAD_MAX_REDACT_STRING_LENGTH`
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
files in base64, and a base64 `data:` URI whose payload is strict base64 of binary data.

A `data:` URI is not trusted by its prefix. Before 1.8.0 any string that began with
`data:<type>;base64,` was a blob and was forwarded without a scan or an audit record,
whatever followed the comma. Now:

- a payload that is not strict base64 (`data:text/plain;base64, call me at ...`) is text and
  is scanned in full;
- a payload that starts like a known file format (PDF, PostScript, PNG, JPEG, GIF, BMP, TIFF,
  WebP, ZIP and Office files, tar, gzip, 7z, RAR, WAV, MP3, Ogg, FLAC, MP4, WebM, SQLite and
  others) is a file. It is a blob whatever share of its bytes is printable, so it is never
  scanned as text. Its edge inspection does not read the base64: it reads the printable
  text in the first and last 4 KB of the file (a JPEG comment, PDF metadata, uncompressed
  page text) with the structured detectors (email, SSN, MRN, IP address, API keys, card,
  phone and the like). A card counts only with a valid issuer and checksum, a phone only
  written like one (`415-555-0134`), an IPv4 address only as four octets standing alone,
  so the numbers inside a PDF do not trip it. These are the formats of 1.8.0; of the formats
  added in 1.9.0 only IPv6 is counted here. An IPv6 address counts only with an IPv4 tail
  that passes the same IPv4 check (`::ffff:192.0.2.5`), or with at least three groups
  (`2001:db8::1`, or all eight written out). Shorter forms such as `2024::`, `::1234` or
  `1:2::` do not count there: compressed image data holds them by chance. A hit replaces
  the whole file with the marker; otherwise it goes out unchanged. Of 510 PDFs from a Linux system, 3 were replaced, each
  with an author email in its metadata. To forward such attachments unchanged, name the
  field in `PAYLOAD_PROTECTED_KEYS` or set `UNMAPPED_BLOB_POLICY=skip`. The proxy does not
  check that the rest of the payload is really that format, so text behind a file signature
  gets only the edge inspection under `warn` and none under `skip`. If callers you do not
  trust can write these fields, use `UNMAPPED_BLOB_POLICY=block`: it refuses such a payload
  with `HTTP 413`;
- a payload that is base64 of text is decoded and the text is scanned in full. Text is a
  `text/*` type (or no type), or bytes that are mostly printable and valid UTF-8 whatever
  the type says. So text-like images such as SVG are scanned as text, and a value the
  detectors find in them is replaced, which can break the image. A `text/*` payload that is
  not UTF-8 is read as UTF-16 if it starts with a byte order mark, otherwise as Latin-1. If
  anything is found, the URI is rebuilt around the redacted text: Latin-1 characters that
  Unicode normalization turns into other characters (`µ`, `½`) become `?`, and UTF-16 comes
  back little-endian. If nothing is found, it goes out unchanged. Under
  `UNMAPPED_BLOB_POLICY=block` such a URI in an unclaimed field is refused with `HTTP 413`;
- any other payload of binary data is a blob: `UNMAPPED_BLOB_POLICY`, the edge inspection
  and the audit record apply to it like any other blob. It is not scanned as a string.

Tool definitions and replayed text (`text`, `reasoning`, `thinking` and the like) have no
blob handling. There a `data:` URI that is not text is scanned as it was in 1.7.3, whatever
its first bytes: decoded if it is UTF-8, otherwise as it stands. A file there can be
rewritten, and `UNMAPPED_BLOB_POLICY` does not apply.

Media in known media fields is not affected.

Text is never a blob. Message text in every provider shape, tool-call arguments (Anthropic
`tool_use.input`, OpenAI `function.arguments`, Responses `function_call.arguments`, Gemini
`functionCall.args`, Bedrock `toolUse.input`), tool results, reasoning and tool definitions
are scanned in full whatever their length. A `data:` string that is not base64
(`data:,some text`) is text too.

Media in fields known to hold it (`image_url`, `input_audio`, `file`, a base64, URL or file
`source`) goes out unchanged and is not a blob.

The edge inspection runs the structured detectors (email, card, SSN, keys and the like)
and their base64, percent and HTML-entity decoding. It does not run the entropy detector or
the name model: random base64 always looks like a secret to the entropy detector, so before
1.8.0 every real image or PDF in an unclaimed field was replaced, with the defaults, by
`[UNMAPPED_BLOB_PII_REDACTED]`. A value encoded at either edge is still found. On 20,000
random 1 KiB binary payloads the edge inspection flagged 12 (0.06 percent); with the entropy
detector it flagged all of them.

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
- the Envoy `ext_proc` listener, one request body at a time;
- request headers on every route that forwards them (see [Request headers](#request-headers)).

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

## Request headers

The proxy copies the client's request headers into the request it sends to the provider.
A header can carry personal data: an end user's email in a custom header, an email used as
a session id, or the end user's IP address in `X-Forwarded-For`. Since 1.8.0 headers are
handled in five groups:

- **The proxy's own headers are not forwarded:** every `X-Shield-*` header,
  `X-Upstream-Base-Url`, and `X-Session-ID`. Set `FORWARD_SESSION_ID_HEADER=true` when a
  gateway or Envoy route behind the proxy reads `X-Session-ID`; it is then scanned like any
  other header. In 1.7.3 all of them were forwarded as sent.
- **Hop-by-hop headers are not forwarded:** `Connection` and every header it names,
  `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`,
  `Proxy-Authorization`, `Proxy-Authenticate`, and `Expect`. They describe the client's
  connection to the proxy. The proxy frames the body it sends itself, so exactly one framing
  header reaches the provider; in 1.7.3 a client's `Transfer-Encoding: chunked` went upstream
  next to the proxy's `Content-Length`. Under Envoy `ext_proc`, Envoy handles these itself.
- **Credentials are forwarded unscanned** and never logged: `Authorization`, `x-api-key`,
  `api-key`, `x-goog-api-key`, `Cookie`, `ocp-apim-subscription-key`,
  `x-functions-key`, `x-portkey-virtual-key`, and any header whose name ends in `api-key`,
  `apikey`, `-token`, `-secret`, `-auth`, `-authorization`, `-password`, `-credential`,
  `-credentials`, `-signature` or `-jwt` (for example `Helicone-Auth`, `x-portkey-api-key`,
  `cf-aig-authorization`, `x-amz-security-token`). What the proxy does with the provider
  credential itself is unchanged.
- **Protocol, SDK, platform and tracing headers are forwarded unscanned:** `Content-Type`,
  `Accept`, `Accept-Language` and the other content negotiation headers; every header starting
  with `openai-`, `anthropic-`, `x-goog-`, `x-amz-`, `x-ms-`, `x-stainless-`, `x-datadog-`,
  `x-b3-` or `x-envoy-`; and `api-version`, `Idempotency-Key`, `X-Request-ID`, `Request-Id`,
  `X-Correlation-ID`, `x-ms-client-request-id`, `traceparent`, `b3`, `grpc-trace-bin`,
  `sentry-trace`, `x-amzn-trace-id`, `x-amz-cf-id`, `x-cloud-trace-context`, `cf-ray`,
  `x-vercel-id` and `fly-request-id`. They carry versions, ids, dates and trace context
  written by an SDK or a platform, and a rewritten id is a failure nobody can debug.
- **Every other header is scanned**, including `User-Agent`, `OpenAI-Organization`,
  `x-goog-user-project`, gateway metadata such as `x-litellm-*`, `Helicone-*` properties
  and `cf-aig-*`, `tracestate`, `baggage`, and any custom header.

`REQUEST_HEADER_PII_POLICY` decides what happens when a scanned header carries personal data:

| Value | Behaviour |
| :--- | :--- |
| `redact` (default) | The detected value is replaced by a fixed marker such as `[REDACTED_EMAIL]` and the rest of the header is kept. The value is not stored and never restored. A `REQUEST_HEADER_PII` audit record names the header and entity type, never the value. |
| `block` | The request is rejected with `HTTP 400`, type `request_header_pii`. The error names the header and entity type. Nothing is forwarded. |
| `pass` | Header values are forwarded unscanned, as in 1.7.3. The proxy's own headers are still removed. |

Add header names to `REQUEST_HEADER_SCAN_EXEMPT` to forward them unscanned; a trailing `*`
matches a prefix. Both settings are overridable per virtual key.

How header values are scanned:

- Only the structured detectors run (email, card, SSN, IBAN, phone, national insurance
  number, cloud and API keys, JWT, IP address) with their base64, percent and HTML-entity
  decoding. The entropy detector and the name model do not run: request ids, idempotency keys,
  hashes and trace ids are what headers carry, and the entropy detector would flag each one.
  A name in a header is therefore not found.
- To avoid rewriting ids, a phone number must be written with a separator or a `+`, a card
  number must have a card prefix and a valid check digit, digits inside a UUID and bare
  digit runs other than card numbers are ignored, and an IP address is acted on only in a client IP header
  (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `True-Client-IP`, `CF-Connecting-IP` and
  similar). Elsewhere an IP-shaped value is usually a version number. These rules are applied
  to each detection before overlapping detections are resolved (since 1.9.0), so an ignored
  detection, such as an IPv6 address with a zone id written against an email, does not hide
  the value it overlaps.
- A card number written with spaces or dashes is redacted in any scanned header. A card
  number written as bare digits is acted on only in a payment header: one whose name has a
  `card`, `cc`, `pan`, `payment` or `credit` segment (`X-Card-Number`, `x-payment-ref`,
  `cc-token-hint`), or one listed in `REQUEST_HEADER_PAYMENT_NAMES` (a trailing `*` matches a
  prefix). There it also needs a length its card network uses and a valid check digit.
  Elsewhere a bare number is an id: on random 16 to 19 digit ids, between 0.4 and 3 percent
  have a card prefix, a card length and a valid check digit, and rewriting them would break
  the same users on every request. When the whole value of an ordinary header is such a
  number, it is forwarded unchanged and reported: a `REQUEST_HEADER_POSSIBLE_CARD` audit
  record names the header (not the value), and a WARNING says how to make the proxy act on it.
- `baggage`, `tracestate` and `Forwarded` are lists. Each piece between `,`, `;` and `=` is
  scanned on its own, so the header keeps its syntax.
- Header names are scanned too. A header whose name carries personal data is not
  forwarded, and the audit record does not repeat the name.
- AWS SigV4 signs the headers listed in its `Authorization` header. A signed header that
  carries personal data cannot be changed without breaking the signature, so the request is
  rejected with `HTTP 400` in `redact` mode too.
- The first time a header name is changed or removed, the proxy logs one WARNING naming the
  header and the entity type, never the value; the audit record is written every time.
- Header characters count toward `PAYLOAD_MAX_SCAN_CHARS`. The server already limits the
  size of a request's headers, so they add little.
- If a detector fails while scanning headers, `FAIL_CLOSED` rejects the request with
  `HTTP 503`. `FAIL_OPEN` removes every header that would have been scanned and forwards the
  rest. An unscanned value is never forwarded.

The Envoy `ext_proc` listener applies the same rules in the request headers phase: it tells
Envoy which headers to remove and which values to replace, or answers the client itself in
`block` mode.

## Limitations

- Only text is redacted. Images, audio and other binary parts pass through untouched.
- Deep walking can be disabled with `ENABLE_DEEP_PAYLOAD_REDACTION=false`, which
  lets unrecognised fields reach the provider unredacted. Message text of every shape
  listed above, tool definitions and `user` are still redacted.
- A protected or skipped key is not inspected at all. Declaring a field that does
  carry personal data will send that data to the provider.

## Related Implementation & Tests

- `llm_shield_proxy/engines/pii_engine.py` (`redact_payload`, `_deep_redact`)
- `benchmarks/payload_walk_latency.py`
- `tests/test_pii_engine.py`
- `tests/test_tool_definition_redaction.py`
