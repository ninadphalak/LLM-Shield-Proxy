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

## One scan before anything else

Since 1.9.0 every route that carries request data scans the request first, in one place
(`llm_shield_proxy/engines/request_scan.py`), and works only on the scanned result after that:

| Route | What is scanned |
| :--- | :--- |
| Provider routes (every method) | Headers, URL path, body: a JSON object by request shape, a JSON `"jsonrpc": "2.0"` object by the stateless branch, any other JSON root (list, string, number) by the generic walk, plain text under `FAIL_OPEN` by one text pass. |
| Envoy `ext_proc` | Headers phase: headers and `:path` with its query. Body phase: any JSON root. |
| `/v1/mcp` | Every member of each call's `params`, strings and object keys, and the `tools/call` tool name. |
| `/v1/guard/redact` | Only `texts[]`. Nothing else in that body is used or returned. |

On the provider routes these steps now run after the scan, on the scanned body: the
watermark, the FinOps `stream_options.include_usage` injection, the blast-radius check, the
canary, the Anthropic adapter, retries and failover. The agent loop breaker also runs after
the scan, but it gets only two keyed digests that the scan makes from the body as received,
so it compares requests as 1.8.0 did in every masking mode. Before 1.9.0 the breaker and the
FinOps injection ran on the raw body before the scan, and the `PROXY_TRAFFIC_EVENT` audit
record named the raw path and session id before any scan.

`PROXY_TRAFFIC_EVENT` is still written for every request other than POST that passes
authentication and the key policy, refused or forwarded, as in 1.8.0. It is now written once
the request has its answer, with the status the client got (1.8.0 wrote `200` before the
body was read, even for a request it then refused). It names the scanned path, or
`[path not recorded]` when the path scan itself refused the request or failed.

Before 1.9.0 three request shapes went out unscanned or failed:

- A POST whose JSON root was not an object answered `HTTP 500`. It is now scanned like the
  same body on any other method and forwarded (or refused as the failure mode says). A
  forwarded one leaves a `PROXY_TRAFFIC_EVENT` with the status the client got, as the same
  body sent with PUT does.
- An `ext_proc` body that was a JSON list, string or number went upstream unchanged. It is
  now scanned.
- An MCP `tools/call` forwarded the tool name, `_meta` and every other sibling of
  `arguments` as sent, and no object key was scanned. Now every string in `params` is
  scanned and every key is scanned like a request body key. A tool name cannot be rewritten
  and still match a tool, so a tool name with personal data gets a JSON-RPC error
  (`-32602`, "tool name contains personal data") and the call is not forwarded. The name is
  checked with the header rules below. The `jsonrpc`, `method` and `id` members are handled
  as before.

On `/v1/mcp` the role check on the tool name still comes first, before the depth check and
the scan, as in 1.8.0: a forbidden call gets `-32003` and a CRITICAL `mcp_tool_forbidden`
record without a scan of its arguments, whatever they hold. The record names the tool only
when the name carries no personal data; otherwise it gives `tool_name_entity_types`. A
`tools/call` without `arguments` is forwarded with `"arguments": {}`, as in 1.8.0.

`MCP_KEY_PII_POLICY` decides what happens to object keys in `params`: `redact` (default)
scans each key with the request body key rules and replaces one with a detection by a
stand-in, and counts keys toward `PAYLOAD_MAX_SCAN_CHARS`; `pass` forwards keys as sent and
does not count them, as 1.8.0 did. Overridable per virtual key. The body key rules act on
high-confidence detections (emails, SSNs, formatted cards, secrets); a key that holds only a
phone number, an IP address or a base64-encoded value still reaches the MCP server as sent.
Nothing restores a rewritten key in the reply, so a tool that looks records up by such a key
sees the stand-in.

Smaller changes that come with the single scan, with no setting:

- The body is read before the headers are scanned. A request with both a header that
  `REQUEST_HEADER_PII_POLICY=block` refuses and a body over `MAX_PAYLOAD_SIZE_BYTES` now gets
  `HTTP 413`, not `HTTP 400`. A masking mode the key's role does not allow (`HTTP 403`) and a
  session store that cannot be reached (`HTTP 503`) are also answered before a header refusal.
- URL path segments count toward `PAYLOAD_MAX_SCAN_CHARS`, as headers do. At the default
  budget this changes nothing; a request close to a small budget can now get `HTTP 413`.
- If a detector fails while the path is scanned, the request gets `HTTP 503` under
  `FAIL_OPEN` too: a path cannot be removed like a header, and an unscanned one is not
  forwarded. A path whose segments this process already found clean is not scanned again,
  so a warm process can forward a common path that a fresh one refuses during the same
  failure. `REQUEST_PATH_PII_POLICY=pass` keeps the 1.8.0 behaviour.
- The refusal lines "Request refused: its text exceeds PAYLOAD_MAX_SCAN_CHARS" and
  "PII Engine failure (FAIL_OPEN)" / "(FAIL_CLOSED)" for a request body now come from the
  logger `llm_shield_proxy.engines.request_scan`, not `llm_shield_proxy.api.main`. The text
  is the same. A log filter or alert that matches the logger name needs the new name.
- A per-key value of `REQUEST_PATH_PII_POLICY`, `AUDIT_SESSION_ID`, `REQUEST_HEADER_FORWARD`
  or `MCP_KEY_PII_POLICY` in `policies.yaml` that is not one of the documented values is not
  rejected: it behaves like the default.
- On `/v1/mcp` the SSRF check, the `resources/read` resource check and their audit records
  still read the call as sent, as in 1.8.0; the records write a URL only in its redacted form.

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
  so the numbers inside a PDF do not trip it. A hit replaces the whole file with the marker;
  otherwise it goes out unchanged. Of 510 PDFs from a Linux system, 3 were replaced, each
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
  similar). Elsewhere an IP-shaped value is usually a version number.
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

### Allowlist mode

`REQUEST_HEADER_FORWARD=allowlist` (since 1.9.0, off by default) forwards only:

- credential headers and protocol, SDK, platform and tracing headers (the two unscanned
  groups above);
- names in `REQUEST_HEADER_SCAN_EXEMPT`;
- names in `REQUEST_HEADER_FORWARD_ALLOW` (comma separated, a trailing `*` matches a prefix),
  still scanned under `REQUEST_HEADER_PII_POLICY`;
- AWS service headers starting with `x-amzn-` (such as the Bedrock guardrail headers
  `x-amzn-bedrock-guardrailidentifier`, `-guardrailversion` and `-trace`), still scanned;
- every header an AWS SigV4 `Authorization` header lists in `SignedHeaders`, still scanned:
  removing a signed header breaks the signature;
- `X-Session-ID` when `FORWARD_SESSION_ID_HEADER=true`.

Every other header is removed, including `User-Agent`, and each removed name gets a
`REQUEST_HEADER_NOT_FORWARDED` audit record and one WARNING per name. A name that carries
personal data, or holds a run of seven or more digits, is recorded as
`[redacted header name]`. The default, `scan`, is the behaviour described above. Both
settings are overridable per virtual key and apply to `ext_proc` too.

Headers that real clients send and that this mode removes unless you list them in
`REQUEST_HEADER_FORWARD_ALLOW`:

| Client or gateway | Headers removed by default |
| :--- | :--- |
| Any HTTP client | `User-Agent` (on the HTTP route the proxy's client then sends its own) |
| W3C trace context | `tracestate`, `baggage` (`traceparent` is forwarded) |
| OpenRouter | `HTTP-Referer`, `X-Title` (app attribution) |
| Cohere | `X-Client-Name` |
| Portkey | `x-portkey-*` routing and config headers (its key headers are credentials and forwarded) |
| LiteLLM | `x-litellm-*` (for example `x-litellm-tags`) |
| Helicone | `helicone-*` other than its auth header |

To keep all of them: `REQUEST_HEADER_FORWARD_ALLOW=user-agent,tracestate,baggage,http-referer,x-title,x-client-name,x-portkey-*,x-litellm-*,helicone-*`.
The OpenAI, Anthropic, Gemini and Azure OpenAI SDK headers are forwarded without a list.

## URL path

Since 1.9.0 the URL path is scanned before it is forwarded or written anywhere. Before, a
path such as `/v1/users/bob@example.com/files` reached the provider, the audit records, the
retry and failover records and the server's access log as sent.

Each path segment is percent-decoded and scanned with the header rules above: the structured
detectors and their decoders only, without bare digit runs, UUIDs, bare-digit phone and card
numbers, and IP addresses. Three more things are not acted on in a URL:

- Credentials: AWS and OpenAI-style keys, GitHub and Slack tokens, JWTs, private keys and
  high-entropy secrets. A credential in a URL is meant for the upstream (a presigned link's
  key id, `?access_token=`, `?key=`), as a credential header is, and rewriting it breaks the
  call.
- A phone or card match inside a longer id, joined to it by a letter, a digit, `-` or `_`.
  An OpenRouter generation id such as `gen-1743464097-8jzPde0IgxLd6GncfBAe` holds a
  timestamp and a digit that look like a phone number. The same holds for an MCP tool name,
  which must still match on the server. Where a value is only written (a session id or a
  JSON path in an audit record) such a match still counts.
- A base64 run that does not decode to readable text (at least 90 percent printable
  characters or whitespace): about 2 in 100,000 random provider ids decode to bytes in which
  a short `x@y.zz` appears.

The `REDACTED_<TYPE>` marker holds only capital letters, digits and underscores; a custom
pattern named `INT#ID` is written `REDACTED_INT_ID`. `REQUEST_PATH_PII_POLICY` decides what
happens when a segment carries personal data:

| Value | Behaviour |
| :--- | :--- |
| `redact` (default) | The segment is replaced by `REDACTED_<TYPE>` (for example `/v1/users/REDACTED_EMAIL/files`). One `REQUEST_PATH_PII` audit record per URL part (`path` or `query`) names the route, how many segments or pairs had a detection (`findings`), the index of the first (`segment_index`, from 0, after the leading slash), the first 20 indexes (`segment_indexes`) and the entity types, never the value. A URL with thousands of detections still writes one record per part. |
| `block` | The request is rejected with `HTTP 400`, type `request_path_pii`. The error names the segment index and entity type. Nothing is forwarded. |
| `pass` | The path is forwarded as sent, as in 1.8.0. |

The setting is overridable per virtual key. The first changed path per route is logged once
as a WARNING with the entity types, never the path.

- After the scan, the provider routes use only the scanned path: the upstream URL, every
  retry and failover URL, audit records and log lines. The unhandled-error log line and the
  ASGI server's access line (`uvicorn.access`) are written with the scanned path too; a
  request target longer than 2,048 characters is not written in those two lines.
- The access line runs outside the request, so it cannot know which key sent it. Its target,
  query included, is scanned unless `REQUEST_PATH_PII_POLICY` is `pass` globally and no role
  in `policies.yaml` sets another value. The scan is one detector pass over the whole decoded
  target, with `/`, `?`, `&` and the `=` of each query pair read as spaces, so each segment
  and query value is scanned as a token of its own, as in the forwarded path. A base64 value
  is caught there too (`/` and `=` are base64 characters). A target with a detection is written decoded, with each detection replaced and the
  rest percent-encoded again. Unlike the forwarded path, credentials in a logged target are
  replaced too: changing a log line breaks no provider call.
- The provider routes do not forward the query string; that is unchanged. On `ext_proc` the
  query of `:path` is scanned pair by pair: a name or value with a detection becomes
  `REDACTED_<TYPE>`, every other pair is kept byte for byte. A changed `:path` is sent back to
  Envoy as a header mutation, with the route cache cleared. Bytes of a `:path` that are not
  UTF-8 are kept as they are in every segment the scan does not change.
- If a detector fails while scanning the path, the request is rejected with `HTTP 503` in
  both failure modes. Unlike a header, a path cannot be removed.
- The work per URL is bounded. At most 256 path segments, query names and query values are
  scanned one by one; a piece already seen in the same URL, or already found clean on an
  earlier request, is not scanned again. All pieces past those 256 are scanned together in
  one more detector pass. Personal data found in that pass cannot be put in its place, so
  under `redact` the request is rejected with `HTTP 414`, type `request_path_pii`, naming
  `REQUEST_PATH_PII_POLICY` (under `block` it is `HTTP 400` as above). Nothing is forwarded,
  and the `REQUEST_PATH_PII` record says `BLOCKED`. In that pass the pieces are separated by
  spaces, so a formatted phone number spread over three segments (`/415/555/0100`) past the
  first 256 pieces is found there and refuses the URL.
- A `REDACTED_<TYPE>` marker can be longer than the value it replaces. When the markers make
  the request target longer than 61,440 characters (the HTTP client accepts at most 65,536,
  upstream base URL included), the request is rejected with `HTTP 414` naming
  `REQUEST_PATH_PII_POLICY` instead of failing with `HTTP 500`.

Measured on the false-positive corpus in `scripts/path_scan_corpus.py`: the paths of the
OpenAI, Anthropic, Gemini, Vertex AI, Azure OpenAI, Bedrock, Mistral, Cohere, Ollama and
LiteLLM APIs plus 100,000 random provider-style ids (file, batch, assistant, thread, run,
vector store, message, response, fine-tune and tool-call ids, UUIDs, Bedrock ARNs, Azure
deployment names, model names with dates, OpenRouter generation ids) changed 0 of 364,529
segments, with two different seeds. Provider query strings (presigned links, access tokens,
GitHub tokens, Gemini `key=`, Azure SAS signatures, OpenRouter ids, paging cursors) changed
0 of 290,000 pairs. Emails, US SSNs, formatted phone numbers and formatted card numbers in a
segment, raw, percent-encoded once or twice, or base64url-encoded, were all caught (16,000 of
16,000), and as query values, percent-encoded, `+`-encoded or base64url-encoded (12,000 of
12,000). The target a log line writes hid every one of them too.
A name in a path is not found (the name model does not run), and a phone number written
as bare digits is not acted on. A value split across two segments
(`/users/bob.smith@/example.com`), glued to other text by `_` (`user_123-45-6789`), written
with `+` between its groups in a path, hex-encoded, base64 of UTF-16 text, or base64 in a
path parameter (`/users;id=<base64>`) is not found either, by the forwarding scan or in a
log line. A JWT in a URL is a credential and is left alone in the forwarded URL; its claims
are not read, so an email inside a JWT's payload is forwarded as sent.

## Session ids in audit records

Before 1.9.0 every audit record that names a session (`PROXY_TRAFFIC_EVENT`,
`PII_REDACTION_EVENT`, retry, failover, breaker, blast-radius, FinOps and canary records)
wrote the client's `X-Session-ID` as sent. An email or a name used as a session id was
written to the audit trail on every request.

`AUDIT_SESSION_ID` decides how records name a session:

| Value | Behaviour |
| :--- | :--- |
| `auto` (default) | An id made only of letters, digits and `._:-`, at most 128 characters, with no finding under the header rules, is written as sent, so UUIDs and request ids read as before. The header rules do not act on names, bare digit runs or IP addresses, so `john.smith`, `5551234567`, `4111111111111111` and `10.0.0.1` are written as sent too. Any other id (an email, a formatted phone number or SSN, also when joined to other text as in `cust-415-555-0100` or `order_4111-1111-1111-1111`) is written as `sid-` and 16 hex characters of an HMAC-SHA256 under a key derived from the audit signing key. Within one process one id gives the same digest, so a session can still be followed. |
| `digest` | Every id is written as its digest. Use this when session ids can be names, bare numbers or IP addresses, or can hold an SSN glued to other text by `_` (`user_123-45-6789`), which the header rules do not find. |
| `raw` | The id is written as sent, as in 1.8.0. |

The digest is the same across processes, workers, replicas and restarts only when
`AUDIT_SIGNING_PRIVATE_KEY` or `AUDIT_SIGNING_KEY_FILE` is set; with the default ephemeral
key every process has its own. The same setting applies to the `stream_digest_receipt` line
written for each streamed reply when `SHIELD_ENCRYPTION_KEY` is set. The session id still
keys the session vault and the breaker state as before; no log line or metric label names it.

The JSON path in an `UNMAPPED_BLOB_FORWARDED` record, and in the `HTTP 413` that names it
under `UNMAPPED_BLOB_POLICY=block`, is built from the client's object keys. Since 1.9.0 a
detection in it is written as `[key]`.

## Limitations

- Only text is redacted. Images, audio and other binary parts pass through untouched.
- Deep walking can be disabled with `ENABLE_DEEP_PAYLOAD_REDACTION=false`, which
  lets unrecognised fields reach the provider unredacted. Message text of every shape
  listed above, tool definitions and `user` are still redacted.
- A protected or skipped key is not inspected at all. Declaring a field that does
  carry personal data will send that data to the provider.

## Related Implementation & Tests

- `llm_shield_proxy/engines/request_scan.py` (`scan_request`, `scan_path`, `session_ref`)
- `llm_shield_proxy/engines/pii_engine.py` (`redact_payload`, `_deep_redact`)
- `scripts/path_scan_corpus.py`
- `tests/test_request_scan_entry.py`, `tests/test_request_path_is_scanned.py`,
  `tests/test_session_id_is_not_written_raw.py`, `tests/test_request_header_allowlist.py`
- `benchmarks/payload_walk_latency.py`
- `tests/test_pii_engine.py`
- `tests/test_tool_definition_redaction.py`
