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
  `inputText`. Bedrock Converse's tool definitions in `toolConfig` and Cohere v1's `tool_results`
  are walked the same way. Gemini `inlineData` parts are media: see
  [Identifiers, type tags and media](#identifiers-type-tags-and-media).
- **Everything else**, walked generically: `metadata`, `user`, `response_format`,
  and any provider-specific or unrecognised field.

Values redacted out of `system`, `instructions`, a system or developer turn, Gemini
`systemInstruction` and Cohere `preamble` are **not restored** into the reply: they are the
application's text, not the caller's. Before 1.8.0 values from `systemInstruction` and
`preamble` were restored. `SYSTEM_PROMPT_VALUES` changes this: see
[Values of a system prompt](#values-of-a-system-prompt).

## Values of a system prompt

A system prompt can hold contact details, or documents that a retrieval application put there.
The provider gets a stand-in for every value found in it. The setting `SYSTEM_PROMPT_VALUES`, for
the whole proxy or per role, says what the reply holds when the model repeats one:

| Value | What the reader of the reply sees |
| :--- | :--- |
| `one_way` (default) | The stand-in. |
| `restore` | The value, as for a value from a user message. |

Any other word stops the start.

With `one_way`, how the stand-in looks depends on the masking mode. In `SYNTHETIC`, the default, it
looks like a real value: an address at `example.com`, `example.net` or `example.org`, or a phone
number that may belong to someone. In `STRUCTURAL_TAG` it is `[EMAIL_1]`, in `STATELESS_CRYPTO`
`[EMAIL_REDACTED_1]`, in `HMAC` a tag with a digest, and in `SCRUB` `[REDACTED]`.

So with the defaults, a support bot whose prompt says "write to help@acme.com" tells the customer
a made-up address. Two settings change that:

- **The prompt holds a few contact details of your own.** List them in `REDACTION_ALLOW_VALUES`
  (`help@acme.com`, or `*@acme.com` for a whole domain). They are then never replaced, anywhere. The
  provider sees them too.
- **The prompt holds only your own data, and the provider must not see it.** Set
  `SYSTEM_PROMPT_VALUES=restore`.

```yaml
# policies.yaml: only the key of the support bot gets the values of its prompt back.
roles:
  support_bot:
    SYSTEM_PROMPT_VALUES: restore
virtual_keys:
  "vk-support-bot-001": "support_bot"
```

**What `restore` exposes.** Do not use it when the prompt holds other people's data, such as
documents, tickets or customer records found by a search, or a key or password: with `restore` those
come back in the reply too.

- The person who reads the reply can get any value of the system prompt back. Asking the model
  to repeat its instructions is enough.
- In `STRUCTURAL_TAG` mode they can write `[EMAIL_1]` in a message and ask the model to repeat it.
- A text in a retrieved document can ask the model to repeat a value, or to put it into a tool call.
  The value is then restored there. A URL in the reply, such as a link or an image address, shows a
  placeholder instead of the value, unless the request held that URL
  ([security](../../security.md)).
- With a session id, the values stay restorable for the rest of the session, also on a turn whose
  prompt no longer holds them, and after the setting is changed back. Do not share one session
  between end users.

**What stays the same with `restore`.** Values from `user` and `safety_identifier` are still not
restored. Tool descriptions have [a setting of their own](#values-of-a-tool-description). `SCRUB` and `HMAC` restore nothing. A stream field that
the proxy does not restore for a user's value, such as the text of Cohere's own stream, keeps the
stand-in. The setting has no effect on `/v1/guard/redact`, where the caller decides which texts it sends
back to be restored.

## One scan before anything else

Since 1.9.0 every route that carries request data scans the request first, in one place
(`llm_shield_proxy/engines/request_scan.py`), and works only on the scanned result after that:

| Route | What is scanned |
| :--- | :--- |
| Provider routes (every method) | Headers and body: a JSON object by request shape, a JSON-RPC 2.0 message sent with `POST` by the stateless branch (see [JSON-RPC messages](#json-rpc-messages-on-the-provider-routes)), any other JSON root (list, string, number) by the generic walk, plain text under `FAIL_OPEN` by one text pass. |
| Envoy `ext_proc` | Headers phase: headers. Body phase: any JSON root. |
| `/v1/mcp` | Every member of each call's `params`, strings and object keys, and the `tools/call` tool name. |
| `/v1/guard/redact` | Only `texts[]`. Nothing else in that body is used or returned. |

The URL path and query are scanned before anything else reads them. See [URL path](#url-path).
Only named query parameters are forwarded, each with a value shape. See [URL query](#url-query).

On the provider routes these steps now run after the scan, on the scanned body: the
watermark, the FinOps `stream_options.include_usage` injection, the blast-radius check, the
canary, the Anthropic adapter, retries and failover. The agent loop breaker also runs after
the scan, but it gets only a keyed digest that the scan makes from the body as received,
so it compares requests in the same way in every masking mode. Before 1.9.0 the breaker and the
FinOps injection ran on the raw body before the scan, and the `PROXY_TRAFFIC_EVENT` audit
record named the raw session id before any scan.

`PROXY_TRAFFIC_EVENT` is still written for every request other than POST that passes
authentication and the key policy, refused or forwarded, as in 1.8.0. It is now written once
the request has its answer, with the status the client got (1.8.0 wrote `200` before the
body was read, even for a request it then refused). It names the path the URL scan returned,
or `[path not recorded]` for a request refused before the scan or by the URL scan itself.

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
  checked with the header rules below; a phone or card match inside a longer name (joined to
  it by a letter, a digit, `-` or `_`) is part of the name and is not acted on. The `jsonrpc`, `method` and `id` members are handled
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
- The refusal lines "Request refused: its text exceeds PAYLOAD_MAX_SCAN_CHARS" and
  "PII Engine failure (FAIL_OPEN)" / "(FAIL_CLOSED)" for a request body now come from the
  logger `llm_shield_proxy.engines.request_scan`, not `llm_shield_proxy.api.main`. The text
  is the same. On `ext_proc` the body-phase lines "Malformed JSON payload blocked" and
  "Failed to redact request payload" moved from `llm_shield_proxy.api.grpc_service` to the
  same logger, and the first now names the error type only. A log filter or alert that
  matches the logger name needs the new name.
- A per-key value of `AUDIT_SESSION_ID`, `REQUEST_HEADER_FORWARD` or `MCP_KEY_PII_POLICY` in `policies.yaml` that is not one of the documented values stops
  the start. See [values in a role](../../policies.md#values-in-a-role).
- On `/v1/mcp` the SSRF check, the `resources/read` resource check and their audit records
  still read the call as sent, as in 1.8.0; the records write a URL only in its redacted form.

## Tool Definitions

A tool's `description`, and the `description` and `title` of every schema inside it,
are text the caller wrote once and sends with every request. Callers do put names and
addresses in them. In `tools`, `functions` and Bedrock Converse's `toolConfig` they are redacted
with `ENABLE_DEEP_PAYLOAD_REDACTION` on or off (`toolConfig` since 1.13.0; before, only with that
setting on), unless an operator listed the field in `PAYLOAD_PROTECTED_KEYS` or `payload_skip_keys`.

Values redacted out of that text in `tools` and `functions` are **not restored** into the reply. If the model
repeats the placeholder, the client receives the placeholder. A value the caller also sent on a
restorable path, such as their own message, gets a second placeholder there, and that one is
restored: it discloses nothing the caller did not send. `TOOL_DESCRIPTION_VALUES` changes this: see
[Values of a tool description](#values-of-a-tool-description). Two places are
exceptions, whose values are restored whatever the setting says: Bedrock Converse's `toolConfig`, and
the tools of a Messages batch item (`requests[].params.tools`).

Values the model can send back as tool arguments stay restorable: `enum`, `const`,
`default` and `examples`. Tool arguments are rehydrated, so the application still
receives a value its schema allows.

### Values of a tool description

The setting `TOOL_DESCRIPTION_VALUES`, for the whole proxy or per role, says what the reply holds
when the model repeats a value of a tool's `description`, or of a `description` or `title` in its
schema:

| Value | What the reader of the reply sees |
| :--- | :--- |
| `one_way` (default) | The stand-in. |
| `restore` | The value, as for a value from a user message. |

Any other word stops the start. The provider gets a stand-in either way.

**What `restore` exposes.** The same as for [a system prompt](#values-of-a-system-prompt): the
person who reads the reply can get any value of the tool descriptions back by asking the model to
repeat them, and a text in a retrieved document can ask the model to put one into a tool
call. A URL in the reply shows a placeholder, as described there. With a session id, the values stay
restorable for the rest of the session. Do not use it when the descriptions hold other people's data, or a key or password: those come back too.

`SYSTEM_PROMPT_VALUES` and `TOOL_DESCRIPTION_VALUES` are independent: each one covers its own text
only. `SCRUB` and `HMAC` restore nothing. On the Envoy listener the value for the whole proxy
applies. The setting has no effect on `/v1/mcp`: a tool description there comes from the MCP
server's reply, not from the request.

## Identifiers, type tags and media

Some values carry structure rather than prose. Rewriting a real one does not protect
anybody and can break the request: a tool result stops matching its call, a schema stops
validating, a model name stops resolving. No string is passed unscanned because of the name
of its key, though. The one exception is by place: the
[token for a remote MCP server](#ids-sealed-values-and-mcp-tokens-by-place). These are read by the structured detectors only: email, SSN, a card
number with a payment IIN and a valid check digit, IBAN, AWS key ids, OpenAI and Anthropic
keys, GitHub and Slack tokens, JWTs and private keys. A key that text finds only by its
entropy (a Google API key, a Stripe, GitLab or Hugging Face key) is not looked for there. These
fields are:

- tool call and item ids (`id`, `tool_call_id`, `tool_use_id`, `call_id`, `file_id`) and tool
  names (`name` of a tool call, function or content block) in a message, a content block or a Responses
  input item. The id keys count further down in one of these too, but not in the input of an OpenAI or
  Anthropic tool call, and not elsewhere in the body. Ids elsewhere: see [the next section](#ids-sealed-values-and-mcp-tokens-by-place);
- signatures (`signature`, `thought_signature`, `encrypted_content`, and Gemini's
  `thoughtSignature` in a part of `contents`) that are not encoded binary;
- a block's `type`, a message's `role`, a document source's `media_type`;
- a string under a built-in structural key: `model`, `type`, `role`, `format`, `object`,
  `index`, `finish_reason`, `$ref`, `$schema`, `mime_type`, `encoding_format`;
- the text fields of a media payload: an image or file URL, `file_id`, `detail`, `format`,
  `media_type`, `mimeType`. In a URL the values of signed-URL parameters and key formats are
  forwarded as sent, as on the [request URL](#url-path).

The entropy tier and the name model do not run there, and a phone number, an IP address or
a digit run that is not a card number is not replaced. A card number counts when it is the
whole value or written in groups (`4111 1111 1111 1111`, `4111-1111-1111-1111`). A bare
digit run inside a longer value is an id, such as a Vertex endpoint id in `model` or a
numeric path segment of a signed URL, and is left alone, even when it passes the card
checks. An email address, SSN, card number or one of those keys written there is replaced.

The tests send a real example of each of these shapes and check that it goes out unchanged:
OpenAI call ids and file ids, Anthropic tool use ids, model names with dates, Bedrock ARNs,
Vertex endpoint ids, UUIDs, MCP tool names, signed S3 and GCS image URLs, and the signatures
of Anthropic thinking blocks and Gemini thought signatures.

A field that holds bytes (`data`, `file_data`, a signature, a `data:` URL) goes out unchanged
when it is encoded binary: a known file format, or at least 128 characters of base64 whose
bytes are not mostly printable text. Anything else there is text: `data`, `file_data` and a
`data:` URL are scanned in full and are never refused as a blob. Base64 of text, plain or in
a `data:` URL, is decoded and scanned; if a value is found, the text is encoded again in the
same alphabet, so the field stays valid base64. Shorter base64 whose bytes are not text is
scanned as it stands, where its random-looking characters can read as a key. A file's
`filename` is scanned in full.

`REFERENCE_FIELD_SCAN=off` (per virtual key, or globally) forwards all of these as sent, as
1.11.0 did. Before 1.12.0 they were forwarded as sent.

Add your own keys with `PAYLOAD_PROTECTED_KEYS` globally, or `payload_skip_keys` per role
in [`policies.yaml`](/docs/policies): a key listed there is skipped whole, never scanned.
JSON is schemaless, so a deployment's own field names cannot be known in advance; naming them
is how you declare them. Sibling fields are still walked. Inside `enum`, `const`, `default`
and `examples` the built-in keys are only field names, so they are scanned in full there.

## Ids, sealed values and MCP tokens by place

A provider's id is long and random, as a key is. An application sends ids back in many other fields: a file in a
vector store, a skill, a Gemini cache. The proxy knows these fields by their place: the route, and the full path from the top of
the body. A field with the same name in a text, a tool call's input, a tool result's text or `metadata` is
data, and is scanned as data.

| Kind | Fields | What the proxy does |
| :--- | :--- | :--- |
| Ids | OpenAI: the ids in Responses, conversations, vector stores, batches, fine-tuning jobs, assistants, threads, containers and Realtime sessions made over HTTP. Anthropic: containers and `skill_id`, `caller.tool_id`, `custom_id`, and every id of a conversation in a message batch. Gemini: `cachedContent`, file search stores, function call ids, the Interactions API. Bedrock Converse: `toolUseId`. | Only the detector for long random strings is left out. An email address, a phone or card number, a labelled key, a key in a known format, or a value the session knows from another text is still replaced. **A random key with no label and in no known format is not found in such a field.** |
| Sealed values | A citation's `encrypted_index`; `encrypted_stdout`; signatures, encrypted content and `redacted_thinking` data in a message batch or a stored conversation; the reasoning `signature` and `redactedContent` of Bedrock Converse; continuation tokens. | Sent as written when it is encoded binary (at least 128 characters of base64, as described above) or passes as an id. Any other string is scanned as text. |
| Token for a remote MCP server | `authorization` of an OpenAI tool of type `mcp`; `authorization_token` in Anthropic's `mcp_servers`; in the `headers` of an OpenAI or Gemini MCP server, each header with a credential's name (`Authorization`, `X-Api-Key`, a name that ends in `-token`, and the others under [Request headers](#request-headers)). | **Sent as written and not scanned.** |

**The provider receives that MCP token.** You put it in the request so that the provider can log in to the MCP server,
and any other value would fail there. No setting changes this. If the provider must not have the token,
do not give it the server as a tool: call the MCP server from your own application. The other headers of the server, its
URL and its description are scanned.

Three fields that your application fills in itself are treated as ids too: `custom_id` of a message batch, `tracing.group_id` of a Realtime
session and `user_profile_id`. A bare random string there is sent as written.

The list is made from the request types of the OpenAI, Anthropic and Google Python SDKs. A test reads those types again each week and
fails when a new SDK has an id field that is not on it.

It does not work for these yet, and an id there can still be replaced:

- organization and project administration, evals, and the hosted agents of OpenAI, Anthropic and Google;
- the websocket APIs and file uploads, which the proxy does not carry;
- an MCP server given to `chat/completions`, as some gateways accept;
- an MCP server whose secret is in its URL: a random part of the path or a `?token=` value is replaced, and the provider then calls the wrong address.
  Give the secret in `authorization` or a header instead, if the server takes it there;
- keys for another service that the provider calls for you: the `apiKey` of Gemini's Google Maps tool, and the `api_key` of a search tool in the
  Interactions API;
- a field that only a compatible server or a gateway defines, and a new field until the list has it.

To send such a field as written, list its name in `PAYLOAD_PROTECTED_KEYS` or `payload_skip_keys`. It is then not
scanned in other places of the body either.

## Numbers that are sent as they are

A JSON number is checked for a card number: 13 to 19 digits, a card prefix and a valid check digit. One that
is found is replaced by a stand-in, which is a JSON string. By chance, about 3.3% of random ids of 13 to 19
digits pass that check too. Timestamps do not. To send such an id unchanged, list its key in
`PAYLOAD_PROTECTED_KEYS` or `payload_skip_keys`. That has no effect inside an Anthropic `tool_use` input or
in the stateless scan of a [JSON-RPC message](#json-rpc-messages-on-the-provider-routes).

Some fields hold JSON as text, such as the `arguments` of a tool call or a tool result. A number in such
a text is found as in any text, for example by the name of its field (`{"customer_id": 5550132}`). The
text stays valid JSON: a made-up number is written as a number, and any other stand-in as a JSON string
(`{"customer_id": "[PHONE_1]"}`). A line break or a tab before a value stays as it was sent, and
only the value is replaced. This holds for the texts of the [guard API](../litellm-integration.md) too. When a
tag in a tool call of the model is restored, the value is a JSON string there too. When the
text writes a value with JSON escapes (`"\u00fcber"` for `"über"`, or `\/` for `/`), the arguments of a tool
call and a reply that is JSON get the value itself back. A value written with `\/`, `\\` or `\"` keeps that
spelling in three cases: directly after `=` or a quote in a text that a tool call writes, such as a line of a
`.env` file or `export NAME='...'` in a shell command; when the JSON in the request stands after other text,
such as a sentence; and when it stands as a string inside other JSON. A character that a text writes as
`\uXXXX` is read as that character, so the value is found and replaced whole.

In a request body, a number is left as sent only at the places the request format of the route defines. The
format comes from the path the client called, never from the body. The places of one format apply on that
format's routes only: a setting of another provider in a chat body is data. On a route that is not in this
table, every number is checked.

A place is the full path from the top of the body. A field with the same name in a message, a tool call's
input, a tool result or `metadata` is data, and its numbers are checked. In a **schema**, the numbers left as
sent are those below `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`, `default`,
`const`, `enum`, `example`, `examples`, or a length or count limit (`maxLength`, `minItems` and the like).
In **tools**, every number is.

| Route ends in | Numbers | Tools | Schemas |
| :--- | :--- | :--- | :--- |
| `chat/completions` | `seed`, `n`, `max_tokens`, `max_completion_tokens`, `top_k`, `logprobs`, `top_logprobs` | `tools`, `functions` | `response_format` below `json_schema`, `schema` or `value`, `structured_outputs.json`, `guided_json` |
| `completions` | as chat, and `prompt` as a number, a list of numbers or lists of numbers (token ids) | | as chat |
| `responses`, `responses/input_tokens`, `responses/compact` | `seed`, `max_output_tokens`, `top_logprobs` | `tools` | `text.format.schema`; the tool schemas in an input item of type `mcp_list_tools`, `tool_search_output` or `additional_tools` |
| `embeddings` | `dimensions`, and `input` as a number, a list of numbers or lists of numbers (token ids) | | |
| `completion` (llama.cpp) | `seed`, `top_k`, and `prompt` as above | | `json_schema` |
| `v1/messages`, `v1/messages/count_tokens`, Vertex `publishers/anthropic/models/...:rawPredict`, Bedrock `invoke` of an Anthropic model | `max_tokens`, `top_k`, `thinking.budget_tokens` | `tools` | `output_config.format.schema`, `output_format.schema` |
| `v1/messages/batches` | the same, below `requests[].params` | | the same, and `tools[].input_schema`, below `requests[].params` |
| `:generateContent`, `:streamGenerateContent`, `:countTokens` | `generationConfig.seed` | `tools` | in `generationConfig`: `responseSchema`, `responseJsonSchema`, `_responseJsonSchema`, `responseFormat.text.schema` |
| `:batchGenerateContent` | the same, below `batch.input_config.requests.requests[].request` | | the same, and the schemas in `tools[].functionDeclarations[]`, below that path |
| Bedrock `converse`, `converse-stream` | in `additionalModelRequestFields`: `seed`, `max_tokens`, `top_k`, `thinking.budget_tokens`, `reasoning_config.budget_tokens` | | `toolConfig.tools[].toolSpec.inputSchema.json`; in `additionalModelRequestFields`: `tools[].input_schema`, `output_config.format.schema`, `output_format.schema` |
| Bedrock `invoke` of an Amazon model | `imageGenerationConfig.seed` | | `toolConfig.tools[].toolSpec.inputSchema.json` |
| Cohere `v1/chat`, `v2/chat` | `seed`, `max_tokens` | `tools` | `response_format` below `json_schema` or `schema` |
| Ollama `api/chat`, `api/generate`, `api/embeddings` | `options.seed`, `options.top_k` | `tools` | `format` |
| `generate`, `generate_stream` (TGI), Vertex `:predict` | `parameters.seed`, `parameters.top_k` | | `parameters.grammar.value` |

On the four OpenAI-shaped routes at the top the same places count inside `extra_body`. The Gemini names count in
snake case too (`generation_config`), and a Gemini token count has the same places below
`generateContentRequest`, with the schemas of its tools. Bedrock `invoke` has the format of the model the path
names; with any other model, or an ARN that does not name one, every number is checked.

Settings of other providers that gateways accept on the chat route, such as `thinking.budget_tokens`, are small
numbers and go out as sent: only a card number is replaced. A long random `seed` can pass the card check. The
format's own `seed` above is safe; a `seed` under another provider's path (`options.seed` or
`generationConfig.seed` on the chat route) is not.

In the stateless scan of a [JSON-RPC message](#json-rpc-messages-on-the-provider-routes) the places are the
tool schemas in a `tools/list` result and in `sampling/createMessage`, `requestedSchema` in
`elicitation/create`, and the `id`.

A card number in any other scanned place is replaced. With `ENABLE_DEEP_PAYLOAD_REDACTION=false`, fields the
proxy does not recognise are not scanned, numbers included. If a provider defines a seed or a schema elsewhere, a number
there that looks like a card number is replaced as well.

## JSON-RPC messages on the provider routes

A `POST` body is a JSON-RPC message when it has `"jsonrpc": "2.0"`, a `method` that is a string, a `result` or an
`error`, and no other members than `id`, `params`, `model` and `stream`. Only `params`, `result` and `error` may
hold an object or a list. Every other body is read by its request shape, as this page describes, whether or not it
has a `jsonrpc` member.

A message gets the stateless scan: every string, object key and number in `params`, `result` and `error`, whatever
`ENABLE_DEEP_PAYLOAD_REDACTION` says. Limits of that scan:

- The `id` and the `method` are sent as written, also when they hold an email address or a card number: the reply
  has to carry the same id.
- It does not read files or documents, does not know a password or a key by the name of its field, does not
  look for the names of participants in a conversation, and does not use a role's own detection profile.

With `SCRUB` or `HMAC` masking, and for a streamed message with `ENABLE_RESPONSE_PII_REDACTION` on, a message gets
the request walk instead, over every field.

`ENABLE_DEEP_PAYLOAD_REDACTION=false` has no effect on a `POST` body with `"jsonrpc": "2.0"`: fields the proxy does
not recognise are scanned too, also inside `extra_body`.

## Token weights

`logit_bias` is forwarded as sent only as a flat map of token ids to weights from -100 to 100.

Since 1.13.0 any other value under `logit_bias` is scanned like an unrecognised field, wherever
the key appears. So are the fields of a `prompt` object besides `variables`, an `extra_body` that
is text or a list, and a document source's `media_type` that is not a string.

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
  so the numbers inside a PDF do not trip it. These are the formats of 1.8.0; the formats
  added in 1.9.0 are not counted here. A hit replaces the whole file with the marker;
  otherwise it goes out unchanged. Of 510 PDFs from a Linux system, 3 were replaced, each
  with an author email in its metadata. To forward such attachments unchanged, name the
  field in `PAYLOAD_PROTECTED_KEYS` or set `UNMAPPED_BLOB_POLICY=skip`. The proxy does not
  check that the rest of the payload is really that format, so text behind a file signature
  gets only the edge inspection under `warn` and none under `skip`. If callers you do not
  trust can write these fields, use `UNMAPPED_BLOB_POLICY=block`: it refuses such a payload
  with `HTTP 413`;
- a payload that is base64 of text is decoded and the text is scanned in full. Text is a
  `text/*`, JSON, CSV or XML type (or no type), or, whatever the type says, bytes that are valid
  UTF-8 or UTF-16 with a byte order mark and hold no control characters. So text-like images such as SVG are scanned as text, and a value the
  detectors find in them is replaced, which can break the image. A payload of a text type that is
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
`source`, Gemini `inlineData`, the `source` of a Bedrock Converse document, image, audio or video
block) is not a blob. Encoded binary there goes out unchanged; see
[Identifiers, type tags and media](#identifiers-type-tags-and-media) for the rest.

Base64 of text there (a `txt`, `csv` or `md` file) is decoded, scanned in full and encoded again
in the same character set. Bytes are text when they are valid UTF-8, or UTF-16 with its byte
order mark, and hold no control characters other than tab and line breaks, in any language. A
file that says it is text (a text, JSON, CSV or XML media type, a Converse `format` such as `txt`,
or a file name such as `notes.txt`) is read as Latin-1 when it is neither, and is taken as binary
only when it starts like a known file format. UTF-16 without a byte order mark is not
recognised.

For a file that does not say it is text, the check above reads the whole value only up to
`PAYLOAD_MAX_REDACT_STRING_LENGTH` base64 characters (8192 by default). A longer one is judged by
samples: up to 4096 characters each from its start, middle and end. If all three samples are
text, the file is decoded and scanned in full, whatever its length, and read as Latin-1 when it
turns out not to be valid UTF-8 or UTF-16 elsewhere. If a sample is not valid text and more than
a quarter of the sampled bytes are not printable ASCII, it is binary and goes out as sent.
Samples that are mostly printable ASCII make it text, as before.

A file is also read this way, since 1.13.0, when it is sent as base64 without a `data:` prefix in one
of these places:

- `file_data` of a Responses `input_file` part, also in a tool output or a prompt variable;
- `file_data` of an OpenAI file part whose `file` has a field besides `file_data`, `file_id` and
  `filename`;
- `images` of an Ollama message or generate request;
- `data` of a Gemini `inlineData` part with a field besides `mimeType` and `data`;
- `result` of a replayed Responses `image_generation_call`.

Elsewhere, such as in a tool call's input or in `metadata`, a field named `file_data`, `images` or
`result` gets no such reading: it follows the rules for any other field there. With
`ENABLE_DEEP_PAYLOAD_REDACTION=false` the top-level `images` of an Ollama generate request is sent
unscanned.

UTF-8 text in these places, and UTF-16 text with a byte order mark, is decoded and scanned. Base64 shorter
than 128 characters that is neither text nor a known file format is scanned as it stands, and a stand-in
can be written into it. For any other binary file only the start and the end are checked: the readable text
in the first and last 4 KB of a known file format, or the first and last 256 base64 characters of any other.
`UNMAPPED_BLOB_POLICY` decides:

| Value | A binary file in one of these places |
| :--- | :--- |
| `skip` | Goes out byte for byte. No check and no audit record. |
| `warn` (default) | Goes out byte for byte with an `UNMAPPED_BLOB_FORWARDED` audit record. If the check finds a value, the whole file is replaced by `[UNMAPPED_BLOB_PII_REDACTED]`. |
| `block` | Refused with `HTTP 413` and an audit record when the check finds a value, whatever the file's length, or when the file is a blob: longer than `PAYLOAD_MAX_REDACT_STRING_LENGTH` and meeting the conditions above. Otherwise it goes out byte for byte, with no audit record. |

A long file whose sampled bytes are mostly printable is not a blob, so `block` sends it when the check finds
nothing. Many PDFs are like that: of 600 real PDFs past the limit, 535 went out under `block`. A value in the
middle of such a file is not found.

The check can be wrong: it replaced 2 to 5 of 4,000 small files of random bytes, and 2 of 1,500 real
PDFs, of which one held a real email address. Checking a large file of an unknown format takes about twice
as long as before 1.13.0: 105 to 150 ms for a 5 MB one, against 50 to 75 ms.

UTF-16 text without a byte order mark is not recognised as text in these places, so a value in it is not
found, also when the file name ends in `.txt`. Of 160 such test files in five languages, each with an email
address, all 160 went out as sent. With 1.12.0 it was 112: the others, mostly Japanese and Arabic, were
changed because their base64 looked like a key. Send such text as UTF-8 or with a byte order mark.

Up to 1.12.0, text of 96 bytes or more that was mostly not ASCII (Russian, Japanese,
Arabic) was taken as binary in the Anthropic, OpenAI and Gemini fields and sent unscanned.

In a Converse block, `UNMAPPED_BLOB_POLICY=block` refuses a binary file that is a blob, as before, and
since 1.13.0 also one of any length in which the check of its start and end finds a value. A long, mostly
printable file, as many PDFs are, is not a blob there either. `warn` and `skip` send a binary Converse file
without that check. To send a Converse file unchecked, list `source` in `PAYLOAD_PROTECTED_KEYS`; `bytes`
has no effect. Up to 1.12.0 the proxy did not know a Converse file as media. With the default
`UNMAPPED_BLOB_POLICY=warn` it changed the bytes of PDF, `docx`, `txt`, `csv`, `html` and `md`
documents and of small PNG images, so they arrived broken. Large images, audio and video arrived
intact.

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

Lower it to bound the CPU time one request can cost: on a laptop, plain prose costs
roughly 0.3 to 0.7 s per MB to scan. Text dense with values, such as a log or an export
full of keys, addresses or card numbers, costs roughly 1 to 6 s per MB.

## Cost

Walking text costs roughly 0.1 to 0.7 ms on a chat payload. A long tool argument costs
what its length costs: about 3.4 ms for 12 KB. Per MB, plain prose costs roughly
0.3 to 0.7 s to scan, and text dense with values costs several seconds. Raising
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
- Header values and names are read with the Tier 1 formats and the overlap rule of 1.8.0, as
  are JSON object keys, session ids, MCP tool names and the keys of a JSON path in a record.
  The formats added in 1.9.0 (spaced SSNs, phone extensions, international phone numbers,
  the newer key prefixes, whole private keys, more dash characters) apply to text values
  only, so an id such as `20230403-010545` or `5037009x224` is handled as in 1.8.0.
- Under that overlap rule the first match wins. In `1299 415-555-0132` a card match covers
  both numbers and is then not acted on, so 1.8.0 forwarded the phone number. Since 1.9.0 a
  dropped match of more than one word is read again from its second word and without its
  last word, so the phone number is redacted (`1299 [REDACTED_PHONE]`). Use
  `REQUEST_HEADER_SCAN_EXEMPT` for a header that must keep such a value.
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

1.8.0 forwarded the URL path as sent, the Envoy `ext_proc` listener left `:path` and its
query alone, and the server's access line, the error lines and `PROXY_TRAFFIC_EVENT` named the
path and query as sent. Since 1.9.0 `REQUEST_PATH_PII_POLICY` (default `redact`, overridable
per virtual key) decides, on the provider routes and on `ext_proc`.

The URL is scanned once, first. Each path segment, query name and query value is
percent-decoded and scanned on its own with the identifier rules. Pieces are never joined, so
no match runs across two pieces. A piece of digits only is an id and is not scanned (an id
list such as `/v1/items/4111/1111/1111/1111` is forwarded as sent), except a query value whose
name says what it holds. A name is split into parts at `-`, `_`, `.`, `[`, `]`, spaces and
lower-to-upper case changes; a part or the whole name without separators must match:

| Name | Check on the digits | Found as |
| :--- | :--- | :--- |
| `card`, `cc`, `ccn`, `pan`, `payment`, `credit`, `cardnumber`, `creditcard`, `cardno` (`card_number=`, `cardNumber=`), and `REQUEST_QUERY_PAYMENT_NAMES` | 13 to 19 digits with a card prefix, a length its network uses and a valid check digit | `CREDIT_CARD` |
| `ssn`, `tin`, `itin`, `nino`, `socialsecurity`, `socialsecuritynumber`, `nationalid` (`social_security_number=`) | 9 digits shaped like an SSN (area not 000, 666 or 9xx, group not 00, serial not 0000) | `SSN` |
| `phone`, `mobile`, `tel`, `telephone`, `msisdn`, `cell`, `phonenumber`, `mobilenumber` | 7 to 15 digits (a leading `+` included, `tel=+14155550132`) | `PHONE` |

So `card=4111111111111111` and `ssn=123456789` are redacted (or refused under `block`), and
the same digits under `id=`, `after=` or `user=`, or as a path segment, are forwarded as ids. A number before or after
a value in the same piece does not hide it: `1299 415-555-0132` is caught. A base64 piece
counts only when its decoded text has a finding of its own, so a paging cursor such as
`{"id":"batch_1","created_at":1734567890}` in base64 is forwarded as sent by `ext_proc`. On
the provider routes `QUERY_FORWARD` still drops a query value whose base64 decodes to text a
detector matches (bare card or SSN digits, an IP address), as before. Nothing is cached:
a URL gets the same answer in every process.

| Value | What happens |
| :--- | :--- |
| `redact` (default) | A piece with personal data becomes `REDACTED_<TYPE>`: `/v1/users/bob@example.com/files` is forwarded as `/v1/users/REDACTED_EMAIL/files`. On the provider routes a query pair with personal data is dropped (`QUERY_FORWARD` picks the other pairs as before). |
| `block` | The request is refused with `HTTP 400` (`request_path_pii`); nothing is forwarded. The values of the signed-URL parameters listed below are not scanned and never refuse a request. |
| `pass` | The URL is forwarded as sent. The access line, the error lines and `PROXY_TRAFFIC_EVENT` are written exactly as 1.8.0 wrote them. |

The path and query of a base URL the client sends in `X-Upstream-Base-Url` or
`X-Shield-Fallback-Url` (with `ALLOW_CLIENT_UPSTREAM_OVERRIDE` on) follow the same policy, before
any provider call. Each is scanned as a URL of its own, with the limits below; an error message
starts with the header's name. Only the path is forwarded: the query, a fragment (`#part`) and a
matrix parameter on the last segment (`;team=a`) are dropped.

Under `redact` and `block`:

- a URL with more than 128 pieces (path segments, query names and query values) or more than
  8,192 characters of path and query is refused with `HTTP 414` (`request_path_pii`) before
  any scan. On the provider routes the path is counted after one percent-decoding and the
  query as sent; on `ext_proc` `:path` is counted as sent. Use `pass` for a key whose clients
  send longer URLs;
- a detector error refuses the request with `HTTP 503` in both failure modes;
- one `REQUEST_PATH_PII` audit record per URL part (`path`, `query`) names the route, how many
  pieces had personal data, the first 20 indexes and the entity types, never the value.

Credentials in a URL are forwarded as sent, because the upstream needs them, and written as
`REDACTED_<TYPE>` or `REDACTED_CREDENTIAL` in log lines:

- the value of a signed-URL parameter, a key or a token. A signed URL works at the signing
  service only when each signed parameter arrives byte for byte, and a key id can be a
  service account email, so these values are not scanned. The list is closed and compared
  without case: GCS V4 `X-Goog-Algorithm`, `X-Goog-Credential`, `X-Goog-Date`,
  `X-Goog-Expires`, `X-Goog-SignedHeaders`, `X-Goog-Signature`; GCS V2 and CloudFront
  `GoogleAccessId`, `Signature`, `Expires`; S3 `X-Amz-Algorithm`, `X-Amz-Credential`,
  `X-Amz-Date`, `X-Amz-Expires`, `X-Amz-SignedHeaders`, `X-Amz-Signature`,
  `X-Amz-Security-Token`; Azure SAS `sig`, `skoid`, `sktid`, `skt`, `ske`, `sks`, `skv`,
  `sv`, `se`, `st`, `sp`, `sr`, `spr`; CloudFront `Key-Pair-Id`, `Policy`; and `key`, `token`,
  `access_token`;
- a key or token in any piece, also glued to a word (`file_AKIA...`): AWS key ids (`AKIA`,
  `ASIA`), GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), Slack tokens
  (`xoxb-` and the like), JWTs, and the provider keys `AIza`, `sk-`, `sk-proj-`, `sk-svcacct-`,
  `sk-admin-`, `sk-ant-`, `sk-or-`, `hf_`, `gsk_`, `xai-`, `glpat-`, `r8_`, `pplx-` and Stripe
  keys.

Every other value is scanned, also under a name that looks like a credential (`session_id=`,
`auth_email=`, `postal_code=`, `pageToken=`); such a value with no finding is written as
`REDACTED_CREDENTIAL` in log lines. A key in another format is written as sent. This is the one difference between the forwarded
URL and the logged one. A phone or card shape inside a longer id
(`gen-1743464097-8jzPde0IgxLd6GncfBAe`) is part of the id and is left alone.

The forwarded URL, the server's access line, the error lines, `PROXY_TRAFFIC_EVENT` and
`PII_REDACTION_EVENT` all use the result of that one scan. The retry and failover records
(`UPSTREAM_RETRY_ATTEMPT` `url`, `PROVIDER_FAILOVER_TRIGGERED` `fallback_url`) and the httpx
`HTTP Request:` log line name the provider's scheme, host and port only, never the path or
query. The access line never scans by itself: a request refused before
the scan (a wrong key, a body over the size limit) is written as `[path not recorded]`. Fixed
routes such as `/health` are written as sent. When every key has `pass`, lines are written as
in 1.8.0. `ext_proc` sends a changed `:path` back to Envoy and asks it to pick the
route again; pieces it does not change keep their bytes. The path counts toward
`PAYLOAD_MAX_SCAN_CHARS`.

Not covered (forwarded as sent):

- a value glued to a word by `-`, `_` or letters (`user-415-555-0132`, `card_4111-1111-1111-1111`);
  provider ids have the same shape;
- a run of digits only as a path segment, or as a query value under any name other than the
  payment, SSN and phone names above (`user=4155550132`, `id=4111111111111111`);
- a phone number with `+` between its groups in a path segment (`415+555+0132`);
- hex, UTF-16 base64 and three or more rounds of percent-encoding;
- a value split over two pieces, and an email inside a JWT's claims;
- a second `:path` entry on `ext_proc`.

## URL query

1.8.0 forwarded no query parameter on the provider routes. Since 1.9.0
(`QUERY_FORWARD=allowlist`, the default) only named parameters are forwarded, each built-in
name has a value shape, and the rest of the query is dropped. The built-in names and the
shape of their values:

| Parameters | Value |
| :--- | :--- |
| `alt` | `json`, `media`, `proto` or `sse` |
| `order` | `asc` or `desc` |
| `beta`, `stream`, `include_obfuscation`, `created_by_me`, `default_only` | `true` or `false` |
| `variant` | `video`, `thumbnail` or `spritesheet` |
| `bucket_width` | `1m`, `1h` or `1d` |
| `limit`, `page`, `page_size`, `pageSize`, `offset`, `starting_after`, `expiry` | up to 6 digits |
| `start_time` | up to 10 digits |
| `api-version` | a date with an optional suffix (`2024-10-21`, `2025-04-01-preview`), `preview`, `latest`, `v1` |
| `purpose`, `endpoint`, `source`, `sample_type`, `validationStatus`, `order_by`, `group_by[]`, `category` | a lower-case word of up to 32 characters |
| `status` | letters and `_` (`QUEUED`) |
| `view` | upper-case letters and `_` |
| `datasetType` | lower-case letters, digits and `-` |
| `supported_parameters` | lower-case words separated by commas |
| `include`, `include[]` | a field path such as `file_search_call.results` or `step_details.tool_calls[*].file_search.results[*].content` |
| `updateMask` | field paths separated by commas |
| `model` | a model id: letters, digits and `. _ : / -`, up to 128 characters |
| `after`, `before`, `after_id`, `before_id`, `run_id`, `pageToken`, `page_token` | a cursor or object id: letters, digits and `. _ - / + =`, up to 256 characters |

Names are case-sensitive and compared after one percent-decoding. A named pair is dropped,
with one `QUERY_PARAMETER_DROPPED` audit record that names the parameter and the reason and
never the value, when its value:

- is longer than 256 characters after one decoding (`too_long`),
- holds `&`, `%` or a control character after one decoding (`unsafe_characters`),
- matches a key or token format the proxy knows: OpenAI, Anthropic (API, admin and OAuth),
  OpenRouter, AWS, Google, Stripe, Hugging Face, Groq, xAI and GitLab keys, GitHub and Slack
  tokens, JWTs and private-key headers (`credential`),
- has a finding under the identifier rules (an email address, a formatted phone or SSN, an
  IBAN), or holds a card number, also joined to other text (`personal_data`),
- does not have its name's shape, or, for a cursor, id or model, is only digits or an IPv4
  address (`unexpected_value`),
- cannot be checked (`scan_failed`),
- or the pair comes after the first 32 named pairs or after the first 256 pairs of the query
  (`too_many`: one record with a count and at most four names; the rest is not read).

A query longer than 256 KiB is not read: nothing in it is forwarded, and one record with
the parameter `*` says `too_long`. Servers such as uvicorn refuse a request line that long
before it reaches the proxy.

The request is still forwarded. A forwarded pair keeps its position and its bytes.

A cursor or an id is a random string, and a random-looking secret (a hex or base64 token, an
AWS secret access key, a key without a known prefix) cannot be told from one: it is forwarded.
So can a person's name written as one word (`JohnSmith`) or a date. Do not put secrets or
personal data in cursor and id parameters. The proxy drops the key formats above, e-mail
addresses, formatted phone numbers, cards and bare numbers there, not arbitrary text. `model`
may also carry a caller-chosen fine-tune suffix (`ft:gpt-4o-mini:acme:<suffix>:...`).
`QUERY_FORWARD=none` forwards no query at all.

Parameters that real calls use and that are not built in, because their values are free text,
opaque or not checked here: `filter` (Gemini, Vertex AI and OpenAI list filters, an
expression that can hold a name), `metadata[...]` (OpenAI), `readMask`, `orderBy`,
`upload_id` and `upload_protocol` (Gemini), `search` and `created_after` (Mistral), and `id`
(OpenRouter `GET /api/v1/generation`). An operator who needs one adds it with
`QUERY_FORWARD_ALLOW`, for example `QUERY_FORWARD_ALLOW=filter,id`. Added names get every
check above except the shape. A `metadata[...]` filter needs each name, such as
`metadata[team]`.

A parameter whose name carries a credential is never forwarded. The name is split into
parts at `-`, `_`, `.`, `[`, `]` and camelCase boundaries. It is a credential name when a part
is one of `key`, `keyid`, `keys`, `apikey`, `sig`, `sas`, `pwd`, `pass`, `passwd`, `pin`,
`otp`, `totp`, `mfa`, `code`, `auth`, `oauth`, `jwt`, `sid`, `secret`, `token`, `cookie`,
`bearer`, `hmac`, `session`, `password`, `signature`, `credential`, `credentials`,
`assertion`, `passphrase` or `authorization`, or when the name holds `password`, `passwd`,
`passphrase`, `secret`, `signature`, `credential`, `cookie`, `bearer`, `assertion`, `session`,
`hmac`, `token`, `apikey`, `accesskey`, `privatekey`, `authorization` or `subscriptionkey`
anywhere. So `session_cookie`, `user_pwd`, `accessKeyId` and `country_code` (an OAuth `code`)
are credential names, and so is `tokenizer`; `monkey`, `design`, `encoding`, `author` and
`nonce` are not. The built-in cursors `pageToken` and `page_token` are forwarded. Listing a
credential name in `QUERY_FORWARD_ALLOW` is refused at start-up; in `policies.yaml` it is
ignored. `QUERY_FORWARD_ALLOW` takes a
comma-separated string or, in `policies.yaml`, a list; a value of another type adds no name
and is reported once per key in the log. The proxy does not read a client key from the query
either: a Gemini client that sends `?key=` must send its key in a header, as before.

`QUERY_FORWARD=none` drops the whole query, as 1.8.0 did. The Envoy `ext_proc` listener,
`/v1/mcp` and `/v1/guard/redact` are unchanged. The query is also scanned as the
[URL path](#url-path) section says.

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

- Only text is redacted. Images, audio and other binary parts of a request pass through untouched.
- Deep walking can be disabled with `ENABLE_DEEP_PAYLOAD_REDACTION=false`, which
  lets unrecognised fields reach the provider unredacted. Message text of every shape
  listed above, tool definitions in `tools`, `functions` and Bedrock Converse `toolConfig`, Cohere v1
  `tool_results`, and `user` are still redacted. Tool definitions in Converse
  `additionalModelRequestFields` are not. Since 1.13.0 an object
  inside an unrecognised field whose `messages`, `contents` or `chat_history` is a list of
  messages is walked as a request of its own, at any depth, and one below the nesting limit is
  refused. A property of that name in a JSON schema is not a conversation.
- A protected or skipped key is not inspected at all. Declaring a field that does
  carry personal data will send that data to the provider.

## Related Implementation & Tests

- `llm_shield_proxy/engines/request_scan.py` (`scan_request`, `session_ref`)
- `llm_shield_proxy/engines/request_walk.py` (the table of request shapes and the walk `redact_payload` runs)
- `tests/test_request_scan_entry.py`, `tests/test_session_id_is_not_written_raw.py`,
  `tests/test_request_header_allowlist.py`
- `benchmarks/payload_walk_latency.py`
- `tests/test_pii_engine.py`
- `tests/test_tool_definition_redaction.py`, `tests/test_tool_description_values.py`, `tests/test_every_request_field_is_read.py`,
  `tests/test_ids_the_client_sends_back.py`, `tests/test_every_sdk_id_field_has_a_place.py`, `tests/test_real_clients_ids_in_requests.py`,
  `tests/test_text_files_in_any_script_are_scanned.py`
