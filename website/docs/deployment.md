[⬅️ Back to README](/)

# Deployment Configuration

LLM-Shield-Proxy is configured with environment variables, and optionally with the [settings files](#settings-files) below. Configuration governs upstream routing, cryptographic keys, performance thresholds, and security policies.

## Minimum configuration

The proxy needs both of these before it forwards a request. Without a client key it answers
401; without a provider key it answers 400 (500 up to 1.15.0).

1. **A client key.** `VALID_VIRTUAL_KEYS` lists the keys your clients send as their bearer
   token. Generate one with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
2. **A provider key.** The proxy replaces the client key with the provider key for the
   request's destination: `OPENAI_API_KEY` for `api.openai.com`, `ANTHROPIC_API_KEY`,
   `GEMINI_API_KEY` and `DEEPSEEK_API_KEY` for theirs, and `UPSTREAM_API_KEY` for any other
   host or when the provider's own key is unset. With no provider key the proxy answers 400 (500 up to 1.15.0).

```bash
export VALID_VIRTUAL_KEYS=<client key>
export OPENAI_API_KEY=<provider key>
llm-shield-proxy --host 127.0.0.1 --port 8000
```

At startup the proxy warns if no client could authenticate. Every other setting below is optional.

## How strict: profiles

`SHIELD_PROFILE` sets a group of settings at once. It needs version 1.16.0 or later. An older version
ignores it without a message, so set the single settings of the second table there. Choose one of three:

| Profile | In one line | What you give up |
| :--- | :--- | :--- |
| `strict` | When in doubt, refuse the request or remove the value. | A value the model rephrased can be removed from the reply. Some files and pictures are refused with `HTTP 413`. |
| `balanced` (default) | The defaults: a request that cannot be scanned is refused. | Personal data the model writes itself reaches the client. Files the proxy cannot read are sent on. |
| `permissive` | When a scan fails, keep the traffic flowing. | Personal data can reach the provider when a scan fails. |

The values each profile gives:

| Setting | `strict` | `balanced` | `permissive` |
| :--- | :--- | :--- | :--- |
| `SHIELD_FAILURE_MODE` | `FAIL_CLOSED` | `FAIL_CLOSED` | `FAIL_OPEN` |
| `NER_PLUGIN_ON_ERROR` | `refuse` | `refuse` | `warn` |
| `ENABLE_RESPONSE_PII_REDACTION` | `true` | `false` | `false` |
| `UNMAPPED_BLOB_POLICY` | `block` | `warn` | `warn` |

A setting you set yourself wins over the profile, also when you set it to its default value. A
[role](policies.md) wins over both for its keys. The name can be written in any case, with spaces around
it. A value with a dot or a slash is the path of [a profile of your own](#a-profile-of-your-own). Any other
value, an empty one included, stops the start with a message that lists the three names.
The `Profile:` line at start-up names the profile, the settings it changed and the ones you set yourself:

```text
  Profile: strict (ENABLE_RESPONSE_PII_REDACTION=true); set by you: UNMAPPED_BLOB_POLICY=warn
```

Before you choose `strict`:

- With reply scanning on, these arrive as the provider sent them: sound in a chat completion, pictures and sound
  in a Responses reply, pictures from the images endpoint, and pictures, sound and video in a Gemini reply. The
  proxy does not read their bytes, so text inside them is not found.
- A reply that is itself a sound, a picture or another binary file arrives as the provider sent it and is not
  scanned. So does text that is not UTF-8, such as a Latin-1 CSV download. A reply labelled JSON that is not valid text is refused with HTTP 502 and the code
  `reply_json_not_text`. With `SHIELD_FAILURE_MODE=FAIL_OPEN`, and always on the Envoy `ext_proc` listener, it
  is passed on not scanned instead. Do not ask for a binary reply with
  `stream: true`: see [Limitations](limitations.md#requests-it-does-not-handle).
- The source links of a Gemini search (`groundingChunks`) keep their long random part, so a random key without a
  known form or label is not found there. An address, a card number and a known kind of key are still replaced.
- With reply scanning on, the ids that a client sends back on its next request arrive as the provider sent
  them. This covers tool calls, messages, files, vector stores and their search results, batches, fine-tuning
  jobs, assistants, threads, containers, evals and the stored objects of Gemini (`cachedContents/...`,
  `files/...`, operations). A random key without a known form or label is not found in such a field. The same
  field name in text, in tool arguments, in a tool's result, in a file or in `metadata` is scanned like any text.
- A short-lived secret that the provider issues to your client also arrives as sent: that of a Realtime session
  (`/v1/realtime/client_secrets`, `/v1/realtime/sessions`) and of a ChatKit session (`/v1/chatkit/sessions`).
- With reply scanning on, these can still be changed, so the file, link or id can break:
    - files whose type is text, such as SVG and CSV, and PDF files, also the ones an Anthropic web fetch returns;
    - pictures at other places, such as OpenRouter's `message.images` and Bedrock replies, and speech from
      `/v1/audio/speech` when it is streamed as events;
    - links that hold a long number, such as Google Maps links (`?cid=...`), because the number reads as a card
      or phone number;
    - links with a long random part outside a Gemini reply's `groundingChunks`, for example in the text or in the
      HTML that Gemini gives for its search suggestions (`renderedContent`);
    - picture links from `/v1/images/generations`. Their long random signature is kept, but a number or a UUID in
      the link can read as a phone or card number, and a link that holds a key id (`X-Amz-Credential`) is always
      changed. Ask for the picture itself instead (`response_format: "b64_json"`), which is kept;
    - ids in the replies of administration APIs (`/v1/organization/...`, `/v1/organizations/...`), of agents that
      the provider hosts (`/v1/agents/...`, `/v1/sessions/...`) and of the Gemini Interactions API, and ids in the
      result file of a batch.

  If you need one of these unchanged, leave reply scanning off (`ENABLE_RESPONSE_PII_REDACTION=false`).
- It refuses ordinary pictures sent as Ollama `images` or as Bedrock Converse images, when the base64 text is
  longer than `PAYLOAD_MAX_REDACT_STRING_LENGTH` (8192 characters). If you send such pictures, set
  `UNMAPPED_BLOB_POLICY=warn` beside `strict`. See
  [Request field coverage](features/data-protection-pii-redaction/request-field-coverage.md#blobs).
- `block` can refuse a large binary file in a field the proxy does not know as a file field, and in a few
  known ones, such as a Responses `input_file` and a Bedrock Converse document. It does not refuse every file.
- It does not read PDF or Word files. Most of them, and most pictures, are still sent to the provider
  unread. To have PDF and Word files read, which is a separate setting (`DOCUMENT_SCAN`), see
  [PDF and Word documents](features/data-protection-pii-redaction/pdf-and-word-documents.md#install).

Before you choose `permissive`, read what `FAIL_OPEN` does in the row for `SHIELD_FAILURE_MODE` under
[Security & Authentication](#security--authentication).

These profiles are not the detector profiles of the custom patterns file (`profiles:` in the file
`CUSTOM_REGEX_PATH` names). Those choose which patterns run.

### A profile of your own

Use a profile file when several deployments must share one level that the three profiles do not give. For one
deployment, set the extra settings beside the built-in profile instead. It needs version 1.16.0 or later.

```bash
# team.env: our level for customer support
SHIELD_PROFILE=strict
DOCUMENT_SCAN=redact
```

The `SHIELD_PROFILE` line is required. It names the built-in profile the file starts from. The other lines are
`NAME=value` lines that change it. Then set `SHIELD_PROFILE` to the path of the file, such as
`SHIELD_PROFILE=./team.env`. A value with a dot or a slash is a path, so `team.env` works too. A relative path
starts from the working folder. A file name with no dot needs `./` before it.

The file differs from a `.env` file in two ways:

- A setting in the environment, a `.env` file or `config.yaml` still wins over it, so one deployment can differ.
- It can hold only the settings below, so it holds no key and can be kept in git.

The file can hold only these settings:

`DETECT_ID_DOCUMENTS`,
`SHIELD_FAILURE_MODE`, `NER_PLUGIN_ON_ERROR`, `ENABLE_RESPONSE_PII_REDACTION`, `UNMAPPED_BLOB_POLICY`,
`DETECT_OTHER_EU_VAT_NUMBERS`,
`DOCUMENT_SCAN`, `DOCUMENT_SCAN_UNREADABLE`, `ENABLE_DEEP_PAYLOAD_REDACTION`, `REFERENCE_FIELD_SCAN`,
`DETECT_NATIONAL_PHONES`,
`REQUEST_HEADER_PII_POLICY`, `REQUEST_HEADER_FORWARD`, `REQUEST_PATH_PII_POLICY`, `QUERY_FORWARD`,
`DETECT_EUROPEAN_ADDRESSES`,
`MCP_KEY_PII_POLICY`, `AUDIT_SESSION_ID`, `RELAY_UPSTREAM_ERROR_MESSAGES`,
`DETECT_VAT_NUMBERS`,
`ENABLE_TIER2_ENTROPY`, `SYNTAX_HASHES`, `REDACT_LOOKALIKES`, `DETECT_IPV6_ADDRESSES`, `DETECT_PASSWORDS`,
`DETECT_LABELED_SECRETS`, `DETECT_DATES_OF_BIRTH`, `DETECT_POSTAL_ADDRESSES`, `REDACTION_DISABLED_TYPES`,
`DETECT_EU_IDS`,
`SYSTEM_PROMPT_VALUES`, `TOOL_DESCRIPTION_VALUES`.

A file that cannot be read, or that has no `SHIELD_PROFILE` line, another setting, a setting twice or a value
that is not valid, stops the start with a message that names the file, and the line if there is one. With
`STARTUP_SETTINGS_FILE_CHECK=warn`, a `config.yaml` or parent `.env` that names a bad profile file is left out
with a warning, and the `Profile:` line shows what runs. A bad file named in the environment or in `./.env`
still stops the start.

The proxy reads the file at start-up, and again when a `.env` file or `config.yaml` it read changes. A change to
the profile file alone takes effect at a restart.

The start-up log names the file, its base and what it sets:

```text
  Profile: /etc/llm-shield-profile/team.env, from strict (ENABLE_RESPONSE_PII_REDACTION=true, UNMAPPED_BLOB_POLICY=block, DOCUMENT_SCAN=redact)
```

This example turns `DOCUMENT_SCAN` on, which needs the PDF reader. The container image has it. A plain
`pip install llm-shield-proxy` does not, and there the proxy does not start with this file: one line says to install
`"llm-shield-proxy[documents]"`.

With the Helm chart, put the file in a ConfigMap and mount it:

```bash
kubectl create configmap llm-shield-profile --from-file=team.env
```

```yaml
config:
  profile: /etc/llm-shield-profile/team.env
extraVolumes:
  - name: profile
    configMap: {name: llm-shield-profile}
extraVolumeMounts:
  - name: profile
    mountPath: /etc/llm-shield-profile
    readOnly: true
```

Restart the pods after you change the ConfigMap. Do not mount it over `/app`.

## Complete Configuration Reference

At start-up the proxy checks the names in the `.env` files and `config.yaml` it read. A name that is likely a misspelling of a setting gets one warning, with the file, the name and "Did you mean ...?"; the line is ignored. `UPSTREAM_MCP_BASE_URL` has a warning of its own there: the proxy reads it from the process environment only. Other names that are not settings of this version (names for other programs, or settings only a newer version has) are ignored and listed in one INFO line per file, at most 8 names. An environment variable whose name is likely a misspelling of a setting gets the same warning, and no other environment variable is mentioned. A name that starts as those of a provider's SDK or of the platform do (such as `ANTHROPIC_`, `OPENAI_`, `AWS_` or `OTEL_`) is left alone. The value is never logged.

### Core Proxy Settings
| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `HOST` | `0.0.0.0` | IP address to bind the server. |
| `PORT` | `8000` | Port to bind the server. |
| `WORKERS` | `1` | Number of Uvicorn worker processes. Above 1, set `REDIS_URL` so the workers share stored values; without it a reply restored by another worker keeps the stand-ins, and the proxy prints a WARNING at start-up. |
| `LOG_LEVEL` | `INFO` | Log verbosity (`TRACE`, `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL`, in any case). The `llm-shield-proxy` command does not start with any other word. |
| `UPSTREAM_BASE_URL` | `https://api.openai.com` | The base URL of the target LLM provider. When it is set, to any value, every request goes there. When it is not set and the proxy also has a key for Anthropic or Gemini, or `EXTRA_PROVIDERS` is set, the path of each request decides (needs 1.16.0 or later): see [Several providers on one proxy](#several-providers-on-one-proxy). |
| `EXTRA_PROVIDERS` | empty | Other providers this proxy serves at the same time, such as a local model server: `name=address`, then optionally a space and the name of the environment variable that holds the key. Separate entries with commas. Clients use `http://<proxy>/<name>/v1`. Needs 1.16.0 or later: see [A local model or another provider next to the cloud ones](#a-local-model-or-another-provider-next-to-the-cloud-ones). |
| `DEFAULT_UPSTREAM_PROVIDER` | `openai` | The provider type (`openai`, `azure`, `anthropic` or `bedrock`) used when the request has no `X-Shield-Provider` header and is not sent to an Anthropic host with a model name that contains `claude`. |
| `AWS_REGION` | `us-east-1` | Under `BEDROCK_AUTH=sigv4`, the AWS region a Bedrock request is signed for when its host name does not name one. `bedrock-runtime.<region>.amazonaws.com` names its region, so with that host this setting is not read. |
| `BEDROCK_AUTH` | `api_key` | How a request to a Bedrock runtime host is authenticated. `api_key`: with a provider key (a Bedrock API key), as for any other provider. `sigv4`: signed with AWS Signature Version 4 using the proxy's own AWS credentials, so no Bedrock API key is configured. See [Bedrock with an AWS role](#bedrock-with-an-aws-role). |
| `ANTHROPIC_ADAPTER_ALL_ROUTES` | `False` | With the upstream at an Anthropic host, only `chat/completions` requests are converted from the OpenAI format. A native `/v1/messages` or `/v1/messages/count_tokens` request goes up in its own format and its reply keeps the Anthropic shape. `True` converts every request and answers in the OpenAI shape, as 1.8.0 did. |
| `FINOPS_STREAM_OPTIONS_ALL_ROUTES` | `False` | With `ENABLE_FINOPS_METERING` on, `stream_options.include_usage` is added only to streamed requests whose path ends in `completions`. `True` adds it to every streamed JSON request, as 1.8.0 did. Only the OpenAI chat and legacy completions APIs define that field: the Anthropic Messages API answers an unknown field with HTTP 400, and the OpenAI Responses API defines `stream_options` with `include_obfuscation` only. |
| `FINOPS_STREAM_USAGE_TO_ALL_CLIENTS` | `False` | When the proxy adds `stream_options.include_usage` and the client did not ask for usage, the client gets the stream without the usage: no last chunk with `choices: []` and no `"usage": null` on the chunks that carry choices. Metering still counts the tokens. A client that sends `stream_options.include_usage: true` gets the usage as the provider sends it. `True` sends the usage to every client, as earlier releases did. |
| `METRICS_MAX_MODEL_LABELS` | `200` | Distinct `model` values of `llm_shield_tokens_total` per process. Later ones, and text that is not written like a model id, are counted as `other`. `0`: no limit on the number. See [token usage](features/advanced-threat-defense-enterprise-resilience/llm-finops-chargeback-meter.md). |
| `METRICS_MAX_VIRTUAL_KEY_LABELS` | `500` | Distinct `virtual_key_id` values of `llm_shield_tokens_total` per process for keys that are not in `VALID_VIRTUAL_KEYS`. Later ones are counted as `other`. `0`: no limit. |

Behind a company HTTP proxy, set `HTTPS_PROXY` (or `HTTP_PROXY` for an `http://` provider address)
where LLM-Shield-Proxy runs, and its calls to the provider go through it. Hosts listed in `NO_PROXY`
are called directly, so list a local model server there.

#### Several providers on one proxy

One proxy can serve OpenAI, Anthropic and Gemini. This needs version 1.16.0 or later. An older version sends every
request to OpenAI. Give the proxy the key of each provider and do not set `UPSTREAM_BASE_URL`:

```bash
OPENAI_API_KEY=sk-...
ANTHROPIC_API_KEY=sk-ant-...
GEMINI_API_KEY=...
```

Point every client at this proxy, as you would with one provider. The path that a client calls decides where its request goes:

| Path | Provider |
| :--- | :--- |
| `/v1/chat/completions`, `/v1/responses`, `/v1/embeddings` and the other paths that only OpenAI has | OpenAI |
| `/v1/messages`, `/v1/messages/count_tokens`, `/v1/messages/batches` and the other paths that only Anthropic has | Anthropic |
| `/v1beta/...`, `/v1/models/<model>:generateContent` and the other paths that only Gemini has | Gemini |
| A path that more than one of them has, such as `/v1/models` or `/v1/files` | Anthropic when the request has an `anthropic-version` header, Gemini when it has an `x-goog-api-key` header, otherwise OpenAI. The Anthropic and Gemini SDKs send these headers. |

- This is on when `UPSTREAM_BASE_URL` is not set and one of these is: `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `EXTRA_PROVIDERS`, or `ANTHROPIC_LOGIN_PASSTHROUGH=true`. So with only an OpenAI key and `EXTRA_PROVIDERS`, a request to `/v1/messages` is refused and does not go to OpenAI. The start-up summary then has the line `Providers by route:`.
- With only an OpenAI key, or no key, and none of these, a path that only Anthropic or only Gemini has is refused too, also for a caller that sends its own provider key (needs 1.16.0 or later). All other paths go to OpenAI.
- To turn it off, set `UPSTREAM_BASE_URL`, also to `https://api.openai.com`. The Terraform module of this repository and the n8n and Open WebUI compose files set it. `AIR_GAPPED_MODE` turns it off too.
- Each provider gets its own key only. `UPSTREAM_API_KEY` is a key for OpenAI here. `FALLBACK_BASE_URL` is used for OpenAI requests only.
- With `ENABLE_OPEN_BYOK_PASSTHROUGH`, a caller that sends its own provider key reaches the provider of its path with that key, also when the proxy has no key for that provider.
- With `OVERRIDE_CLIENT_AUTH`, every caller is accepted and uses the proxy's keys for all three providers.
- A proxy key whose [role](policies.md) has its own `upstream_api_key` can use the OpenAI paths only. On another path it gets HTTP 403.
- Providers that share OpenAI's paths, such as OpenRouter, Groq, Azure OpenAI, Ollama or a company gateway, need a name: see [the next part](#a-local-model-or-another-provider-next-to-the-cloud-ones).

The proxy never guesses. It refuses a path that it cannot place with HTTP 400 and sends nothing. It does the same when it has no key for the provider of the path and the caller did not bring its own:

```json
{"type": "error", "error": {"message": "/v1/messages is a path of Anthropic, and the proxy has no Anthropic key, so nothing was sent. Providers on: OpenAI, Gemini; off: Anthropic (ANTHROPIC_API_KEY is not set). Set ANTHROPIC_API_KEY on the proxy, or set UPSTREAM_BASE_URL to send every request to one address.", "type": "invalid_request_error", "code": "provider_key_missing"}}
```

For a path that it cannot place, `code` is `no_provider_for_path`. A common cause is a client base URL with `/v1` too many or too few: it ends in `/v1` for the OpenAI SDK and has no path for the Anthropic and Gemini SDKs. The audit record of a request names the rule that decided, in the field `route_rule`.

#### A local model or another provider next to the cloud ones

This needs version 1.16.0 or later. `EXTRA_PROVIDERS` gives a name to each further provider, and the proxy serves it under
that name. This example serves OpenAI, Anthropic and a local Ollama with one proxy:

```bash
OPENAI_API_KEY=sk-...
ANTHROPIC_API_KEY=sk-ant-...
EXTRA_PROVIDERS="ollama=http://localhost:11434"
```

```python
from openai import OpenAI
from anthropic import Anthropic

cloud = OpenAI(base_url="http://localhost:8000/v1", api_key="<proxy key>")
claude = Anthropic(base_url="http://localhost:8000", api_key="<proxy key>")
local = OpenAI(base_url="http://localhost:8000/ollama/v1", api_key="<proxy key>")
```

Ollama's own API works too, for example `http://localhost:8000/ollama/api/chat`. Give Ollama's address without `/v1` for that.
Other servers with an OpenAI-compatible API, such as vLLM, LM Studio or llama.cpp, are set up the same way; we tested with a
stand-in, not with each server. We ran Ollama 0.40.26 with the model `qwen2.5:0.5b` once by hand, on Windows, with the proxy on
the same computer and in Docker Desktop: `/ollama/v1/chat/completions`, whole and streamed, and `/ollama/api/chat`.

A provider that needs a key gets the name of the environment variable that holds it, after a space:

```bash
OPENROUTER_API_KEY=sk-or-...
AZURE_KEY=...
EXTRA_PROVIDERS="ollama=http://localhost:11434,openrouter=https://openrouter.ai/api/v1 OPENROUTER_API_KEY,azure=https://<resource>.openai.azure.com AZURE_KEY"
```

The Azure client then uses `azure_endpoint="http://localhost:8000/azure"`.

An entry can also be a second account at Anthropic or Gemini, such as `team-claude=https://api.anthropic.com TEAM_KEY`. The key
goes in the header that provider reads. At Anthropic's address, here or in `UPSTREAM_BASE_URL`, the key goes in `x-api-key` and the proxy
adds an `anthropic-version` header when the client sends none; only a `/v1/chat/completions` request that is not converted keeps the key in `Authorization: Bearer` and gets no version header.
A request to `/team-claude/v1/chat/completions` with a model name that contains `claude` is converted to Anthropic's format and
its reply is converted back, as with that address in `UPSTREAM_BASE_URL`.

- **Names** have lower-case letters, digits and `-`. The first words of the proxy's own paths and of the cloud providers' paths are reserved (such as `v1`, `api`, `openai`, `model`, `metrics`).
- **Keys.** An entry without a variable name needs no key: the proxy removes every key, cookie and other credential header (such as `X-Auth-Token`) from the request and sends none. An entry with one gets that key and no other. The variable must be in the process environment (`docker run -e`, Compose `environment`) or in Vault. It is not read from a `.env` file in the proxy's folder. It cannot be one of the proxy's own settings, such as `OPENAI_API_KEY`.
- **Who can use it.** Every proxy key can use every entry. With `OVERRIDE_CLIENT_AUTH` every caller can. A caller that shows only its own provider key (`ENABLE_OPEN_BYOK_PASSTHROUGH`), and a proxy key whose [role](policies.md) has its own `upstream_api_key`, get HTTP 403.
- **No failover.** A request to a named provider goes to that provider only. `FALLBACK_BASE_URL` is not used for it. With `ALLOW_CLIENT_UPSTREAM_OVERRIDE`, a request that also has `X-Upstream-Base-Url` or `X-Shield-Fallback-Url` gets HTTP 400.
- **Next to `UPSTREAM_BASE_URL`.** Named providers work with and without it. Without it, a path that starts with an unknown name (`/olama/v1/...`) gets HTTP 400 with the names there are. With it, such a path goes to that address, as before.
- **Same scan.** Requests to a local model are redacted as well.
- `AIR_GAPPED_MODE` and requests signed with an AWS role (`BEDROCK_AUTH=sigv4`) do not work with a named provider. The proxy does not start with `EXTRA_PROVIDERS` and `AIR_GAPPED_MODE`.

**The proxy in Docker, the model on the same computer.** Inside the container `localhost` is the container. Write
`EXTRA_PROVIDERS="ollama=http://host.docker.internal:11434"`. On Linux, also add
`--add-host host.docker.internal:host-gateway` to `docker run`. Ollama on Linux listens on `127.0.0.1` only, which a container
cannot reach: change `OLLAMA_HOST` for Ollama to an address the container can reach. `OLLAMA_HOST=0.0.0.0`
opens Ollama to your whole network.

**Slow local models.** A reply that is not streamed has 120 seconds. Raise `HTTP_TIMEOUT_SECONDS` for a slower model.

**Behind a company HTTP proxy.** With `HTTP_PROXY` set, list the local server in `NO_PROXY`, for example
`NO_PROXY=localhost,host.docker.internal`.

At start-up the proxy prints one line for each entry, with its address and the name of its key's variable or `no key`. It
warns when an entry's key goes over plain `http` to another computer. The audit records of these requests have the entry's
name in the field `upstream_provider`.

`HOST`, `PORT`, `WORKERS`, `LOG_LEVEL` and the `TLS_*` settings are read by the
`llm-shield-proxy` command, which is also the container image's entrypoint. Starting the app
with `uvicorn` directly ignores them.

At any log level, including `DEBUG` on the root logger, the proxy drops the records of the `hpack` library. At DEBUG they carry the HTTP/2 request headers of calls to the provider, among them the `:path` with a `?key=` query and the `x-goog-api-key` value.

The `llm-shield-proxy` command checks the settings before it starts. A value it cannot use (a
number that is not a number, an unknown `SHIELD_FAILURE_MODE`, an `UPSTREAM_BASE_URL`,
`FALLBACK_BASE_URL`, `REDIS_URL` or, with `AIR_GAPPED_MODE`, `EGRESS_GATEWAY_URL` without a
scheme and host) stops it with one line per setting, naming the setting and the fix, and exit
status 2. The value is not printed. With `STARTUP_URL_CHECK=warn` a URL setting without scheme
and host is reported the same way, as a warning, and the proxy starts, as 1.8.0 did; requests
that need that URL then fail. The default is `refuse`; its line for a URL setting also names
`STARTUP_URL_CHECK=warn`.

A settings file the proxy rejects also stops the start: a `config.yaml` or `.env` file (see
[Settings files](#settings-files)) with a value that is not valid, or with a weak
`SHIELD_ENCRYPTION_KEY`. One line names the file and the setting, never the value, and the exit
status is 2. Starting the app with `uvicorn` directly refuses the same way. With
`STARTUP_SETTINGS_FILE_CHECK=warn` the proxy logs the same line as a warning and starts without
that file, as 1.8.0 did. Set it in the environment or in `./.env`. Unlike 1.8.0, the client keys
in `VALID_VIRTUAL_KEYS` are then still accepted; 1.8.0 answered every request with 401.

The other start-up refusals also print one line that says what is wrong and what to change:
a weak `SHIELD_ENCRYPTION_KEY`, an ext_proc listener that a setting asks for but that cannot
run, a failed FIPS self-test with `FIPS_STRICT_MODE`, Vault secrets that cannot be loaded, a
[policy file](policies.md#start-up-checks) that cannot be used, an
`AUDIT_SIGNING_KEY_FILE` that cannot be read or holds no key, an `AUDIT_SIGNING_PRIVATE_KEY` that
is not a key, and audit-log settings that cannot
be used, a credential name such as `key` in `QUERY_FORWARD_ALLOW`, and a `REDACTION_ALLOW_VALUES` or `REDACTION_DISABLED_TYPES` value that is over its bounds, shaped like a key, or names an unknown type. The `llm-shield-proxy` command then exits with status 2; up to 1.8.0 these printed a
traceback and exited with status 3. Start with `--log-level debug` to see the traceback as well.
Started with plain `uvicorn`, the proxy exits with uvicorn's own status, and the
audit signing key refusals and the audit-log one still print a traceback, because they
happen while the app is loaded.

With any number of workers, the command also prints one line and exits with status 2 when only a part
of the inbound TLS files is set (see [TLS](#tlshttps-deployment)), or when one of them is missing or cannot be read.

With more than one worker (`--workers` or `WORKERS`), the command first checks what it can without
loading the app. It prints one line, exits with status 2 and starts no worker for:

- a setting that is not valid, a settings file it rejects, a URL setting (`NER_PLUGIN_URL` included)
  that is not usable, or a credential name in `QUERY_FORWARD_ALLOW`
- a policy file or an audit signing key that cannot be used
- audit-log settings that do not fit together, an `AUDIT_DURABLE_PATH` whose folder cannot be made, or
  one without a placeholder that names a file the proxy cannot read or continue. With `{instance_id}`
  or `{pid}` in the path, only the folder before the placeholder is checked
- a file that is missing or cannot be read: `CUSTOM_REGEX_PATH`, `ONNX_MODEL_PATH`, `CA_BUNDLE_FILE`
  or an outbound client certificate or key
- an inbound TLS certificate, key or client CA file that is missing or cannot be read, or whose content
  cannot be used. With a key that has a password, the content is not checked
- `DOCUMENT_SCAN` without pypdf, or `BEDROCK_AUTH=sigv4` without botocore
- a weak `SHIELD_ENCRYPTION_KEY`, when `ENABLE_VAULT_SECRETS` is off

Every other refusal is made inside a worker: what a custom patterns file, a name model or an outbound
certificate file contains, `REDACTION_ALLOW_VALUES`, `REDACTION_DISABLED_TYPES`, a name service
outside your network, Vault, the ext_proc listener and the FIPS self-test. The worker prints its line,
but the command can then exit with status 0 or start the worker again. These cases start the workers
again without end: an audit file named with `{instance_id}` that cannot be continued, an audit folder
named with a placeholder that cannot be made (`logs/{instance_id}/audit.jsonl`), a placeholder the
proxy does not know or that is not closed (`{pid`), a last audit record whose `sequence` is not a
number, and an inbound TLS key with a password whose certificate file holds no certificate. A damaged audit file
without a placeholder in its path, whose last line is JSON but not an object, stops the command with
a traceback and exit status 1. Plain
`uvicorn llm_shield_proxy.api.main:app --workers 2` can exit with status 0 or restart its workers
after any refusal. Where a process supervisor reads the exit status, check `/readyz` as well, or run
one worker per container. `--reload` makes the same check first and exits with status 2.

## Settings files

Besides the environment, the proxy reads settings from files. When two places set the same
setting, the later one in this list wins:

1. The default value, or the value the [profile](#how-strict-profiles) gives.
2. A `.env` file inside the installed `llm_shield_proxy` package folder, if there is one.
3. `.env` in the working folder.
4. Only when the working folder has no `config.yaml`: the nearest `.env` file in the working
   folder or in any folder above it. A `.env` in a parent folder is read this way.
5. The process environment.
6. `config.yaml` in the working folder. Its keys are setting names, in any case
   (`max_retries: 0`). A key with no value leaves the setting as the steps above set it.

When every start-up check has passed, the proxy logs one summary at INFO level: where it listens and
forwards, what it detects, the session store, the profile, the failure mode, the Envoy listener and the MCP server.
`Policies file:` gives the path of the policies file in force, how many roles it holds, how many keys
it gives a role and the name of its default role, or `none`. The last line, `Settings files read:`, gives the paths of the
`.env` files and `config.yaml` it read, or `none`. The summary never holds a key or what a settings
file contains. To keep
a parent folder's `.env` out, put a `.env` file (it can be empty) or a `config.yaml` in the
working folder. A setting made in any of these files counts as set, the same as in the
environment (for example `ENABLE_EXT_PROC=true`, below).

The subcommands that serve no traffic (`assess`, `benchmark`, `compliance-report`) do not
refuse. They log a settings file or a custom patterns file they could not use as one warning
line, and carry on without it. `assess`, `benchmark` and `redact` do refuse an audit signing key
that cannot be used, with the same line as at start-up and exit status 2. `compliance-report` logs
that line as a warning and reports name redaction as unknown.

#### Changing the files while the proxy runs

Every worker compares the content of these files with what it last read, every
`POLICIES_RELOAD_INTERVAL_SECONDS` (default `5`), and reads the settings again when it differs. It
does not matter how the file was saved: in place, as a new file renamed over the old one, or by an
update of a Kubernetes ConfigMap or Secret that is mounted as a folder. To remove a client key, take it out of `VALID_VIRTUAL_KEYS` in the file. New requests
with that key get a 401 after the next check. A request that is already running goes on to its end.

Save by rename: write a new file, then move it over the old one. A file written in place can be read
half-written, and its settings then apply until the next check.

With the Helm chart, a changed client key needs new pods. The working folder of the container image is
`/app`. It holds the program, so do not mount a folder over it, and Kubernetes never updates a single file mounted with `subPath`. Keep the keys in the Secret,
and restart the pods after you change it (`kubectl rollout restart deployment/<name>`). The policies
file can be mounted as a folder and is applied without a restart: see [Files and disks](#files-and-disks).

- Each worker logs one line for a change it applied, with the file, the first 8 characters of the
  file's SHA-256 and how many client keys are accepted now: `Settings reloaded after a change in
  /app/config.yaml (sha256 1f2e3d4c). Client keys accepted: 3`.
- A file that cannot be read, or that holds a value the proxy rejects, changes nothing. It is
  logged once as a warning.
- Only the files found at start-up are read again. A file that appears later, also one in the
  working folder, is not read until a restart. A new `config.yaml` or `.env` in the working folder is
  logged once as a warning.
- **Deleting a settings file does not revoke the keys in it.** Save it without them, or restart the
  proxy. Deleting a file changes nothing, and is logged once as a warning. What it set stays in force, also
  when another settings file changes, until the file is back or the proxy restarts. A `.env` in a
  parent folder does not take its place before a restart. To remove a setting, take its line out of
  the file.
- **A setting made in the process environment needs a restart.** The proxy reads its environment
  only once. This includes keys that Docker (`environment:`, `env_file:`) or Kubernetes (`env`,
  `envFrom`) passes as environment variables, and the environment wins over `.env`: a key removed
  from `.env` still works while the environment sets `VALID_VIRTUAL_KEYS`.
- `HOST`, `PORT`, `WORKERS` and `LOG_LEVEL` apply only at start-up.
- **On Windows with more than one worker, a removed key can work for longer.** A worker that gets no
  requests may not look at the files until its next request, however late that is. That request, and
  others that reach the worker at the same moment, can still be answered with the old settings. On
  Windows run one worker, or restart the proxy after you remove a key.

### API Keys
Provide the central API keys the proxy will use to authenticate with upstream providers.
| Environment Variable | Description |
| :--- | :--- |
| `UPSTREAM_API_KEY` | Key for any upstream host not listed below, and the fallback when a listed provider's key is unset. |
| `OPENAI_API_KEY` | OpenAI API key. |
| `ANTHROPIC_API_KEY` | Anthropic API key. |
| `GEMINI_API_KEY` | Google Gemini API key. |
| `DEEPSEEK_API_KEY` | DeepSeek API key. |

### Security & Authentication
| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `VALID_VIRTUAL_KEYS` | `""` | Comma-separated list of authorized client tokens. Required: with it empty, and neither setting below on, every request gets a 401. Set it in [a settings file](#changing-the-files-while-the-proxy-runs) to add and remove keys without a restart; a change to an environment variable needs one. |
| `ENABLE_OPEN_BYOK_PASSTHROUGH` | `False` | Allow unrecognized provider-formatted keys (e.g. `sk-proj-...`) to pass through to the upstream provider. |
| `OVERRIDE_CLIENT_AUTH` | `False` | Strip the client's API key and replace it with the proxy's configured upstream API key. Any caller is accepted. With [several providers on one proxy](#several-providers-on-one-proxy), a caller gets the key of the provider of its path: `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, or for OpenAI `UPSTREAM_API_KEY` and, when that is not set, `OPENAI_API_KEY`. |
| `ANTHROPIC_LOGIN_PASSTHROUGH` | `False` | Send Claude Code's own claude.ai login to `https://api.anthropic.com` in the `Authorization` header it came in. For a proxy on your own machine that carries your own sign-in; not for a shared proxy that carries other people's sign-ins. The caller must send a key of `VALID_VIRTUAL_KEYS` in `X-Shield-Virtual-Key`. Applies to `/v1/messages` and `/v1/messages/count_tokens`, not in air-gapped mode. Everywhere else the proxy's provider key replaces what the caller sent. [`llm-shield-proxy agent claude`](coding-agents.md#with-a-claudeai-login) turns it on for a run without an API key. Needs 1.16.0 or later. |
| `UPSTREAM_KEY_HEADER` | `auto` | The header that carries a provider key the proxy adds: for a virtual key, under `OVERRIDE_CLIENT_AUTH`, and `FALLBACK_API_KEY` on a failover. `auto` sends it in `x-goog-api-key` on the Gemini API, in `api-key` on Azure OpenAI, and as `Authorization: Bearer` everywhere else (an Anthropic Messages request still gets `x-api-key`). The Gemini API is a path ending in `:generateContent` or `:streamGenerateContent` on any host but Vertex AI (a host ending in `aiplatform.googleapis.com`, or a path with `/projects/` and `/locations/` segments), or any path on `generativelanguage.googleapis.com` except the OpenAI-compatible one (`/openai/`). Azure OpenAI is a host ending in `.openai.azure.com` or `.cognitiveservices.azure.com`, a path starting with `/openai/` on a host ending in `.services.ai.azure.com` (Azure AI Foundry), or a path with `/openai/deployments/`. `authorization` sends `Authorization: Bearer` everywhere, as 1.9.x did. A Gemini key sent as `?key=` is not used under either value: send it in the `x-goog-api-key` header. |
| `CORS_ALLOWED_ORIGINS` | `""` | Comma-separated list of the browser origins (scheme, host and port, such as `https://app.example.com`; one slash at the end is ignored) whose pages may call the proxy and read its replies. An allowed origin is named in `Access-Control-Allow-Origin` on the preflight answer and on every reply of the provider routes, `/v1/guard/*` and `/v1/mcp`, streams and errors included, and those replies carry `Vary: Origin`. The proxy's own pages (`/metrics`, the health checks, `/docs`) never name an origin, so no page of another site can read them. Its preflight answer also allows the request headers the page asks to send, such as the ones the provider SDKs add (at most 50 names; past that it allows none). An origin that is not listed gets no such header. `*` allows every origin. `Access-Control-Allow-Credentials` is never sent, so a page sends its key in a header, not in a cookie. Empty, no page of another origin can read a reply. The provider's own `Access-Control-*` headers are never passed on, whether this is set or empty. |
| `SHIELD_PROFILE` | `balanced` | Sets a group of settings at once: `strict`, `balanced`, `permissive` or the path of a profile file. See [How strict: profiles](#how-strict-profiles). Needs 1.16.0 or later. |
| `SHIELD_FAILURE_MODE` | `FAIL_CLOSED` | Security posture on unexpected errors (`FAIL_CLOSED` terminates, `FAIL_OPEN` bypasses). In a streamed reply, an error while one event is handled, or an event that is a JSON list or string, ends the stream under `FAIL_CLOSED`; under `FAIL_OPEN` it concerns that event only, which is scanned (with `ENABLE_RESPONSE_PII_REDACTION`) and restored as a whole, and the next event is handled as usual. A value cut between that event and the one before or after it is not caught. When the scan of a reply itself fails (`ENABLE_RESPONSE_PII_REDACTION`), `FAIL_CLOSED` answers a whole reply with `HTTP 502` (`reply_scan_failed`) and ends a stream with an error event (`shield_stream_aborted`): text the stream sent before stays with the client, and text still held is not sent. `FAIL_OPEN` sends the text not scanned and logs a WARNING. Up to 1.15.0 it was sent in both modes. Each `data:` line is read on its own, and a line that is not JSON is scanned and restored as text in both modes. On the native Gemini and Ollama routes a list or string is scanned and restored as a whole in both modes. When the session store (`REDIS_URL`) cannot be reached, answers too slowly (5 seconds) or fails while a request with `X-Session-ID` loads its vault: `FAIL_CLOSED` refuses the request with `HTTP 503` (`session_store_unavailable`) and forwards nothing; `FAIL_OPEN` redacts the request with a vault kept for that request only (it holds at most `VAULT_MAX_ENTRIES_PER_SESSION` values), restores the reply from it, and saves nothing for the session. When the store fails later in the request, while new values are recorded in it, the request is refused with `HTTP 503` (`session_store_unavailable`) in both modes. Any other check that needs the store, such as the agent loop breaker, answers `HTTP 503` when the store fails, in both modes. Stored session data the proxy cannot read does not block the session: unreadable entries are skipped, a count that is not a whole number is set again from the stored entries, and a session key that is not a Redis hash is removed and a new vault started. |
| `ENABLE_AGENT_BREAKER` | `True` | Answer 429 when one session sends the same agent step `AGENT_BREAKER_THRESHOLD` times in a row and the provider answered the ones before. Retries after a provider error, plain chat turns and parallel calls do not count. With `False` no breaker state is kept. Settable per role. See [the agent loop breaker](features/advanced-threat-defense-enterprise-resilience/composite-agent-loop-circuit-breaker.md). |
| `AGENT_BREAKER_THRESHOLD` | `3` | How many times in a row a step may be sent before it is refused. With `3`, a step answered twice is refused the third time. |
| `AGENT_BREAKER_ALLOW_CLIENT_BYPASS` | `False` | Honour the client header `X-Shield-Bypass-Breaker: true`. Before 1.8.0 every caller could send it. Settable per role, to grant it to chosen keys only. |
| `ALLOW_CLIENT_UPSTREAM_OVERRIDE` | `False` | Let a client choose the upstream with the `X-Upstream-Base-Url` header, and the failover target with `X-Shield-Fallback-Url` (that one also needs `ENABLE_RETRY_FAILOVER`). A host chosen this way gets a proxy-held key only if it is a known provider's API host (that provider's key) or the configured upstream host. Any other host is refused for virtual keys, and a caller's own key is forwarded as sent. A value with a user name or password (`user:password@host`) is refused with `400`. With `AIR_GAPPED_MODE` on, a request with `X-Upstream-Base-Url` is refused with `403`, and so is a `POST` with a JSON object body and `X-Shield-Fallback-Url` while `ENABLE_RETRY_FAILOVER` is on; other requests ignore that header. |
| `CA_BUNDLE_FILE` | `None` | Path to a CA bundle, a PEM file or a folder, used to verify the certificates of the provider and of HashiCorp Vault. For the provider the bundle replaces the system's certificates, for Vault it is added to them. `INSECURE_SKIP_VERIFY` does not turn off the check of Vault. The command line option is `--ca-bundle-file`. |
| `INSECURE_SKIP_VERIFY` | `False` | Do not verify the provider's certificate. For local tests only. The command line option is `--insecure-skip-verify`. |
| `CLIENT_CA_FILE` | `None` | Path to a CA bundle used to verify the client certificates of inbound mTLS. Set `TLS_CERT_FILE` and `TLS_KEY_FILE` too, and then a client certificate is required. Without them the proxy does not start. The command line option is `--client-ca-file`. |
| `ENABLE_MTLS` | `False` | Legacy switch for outbound mTLS. On, `SSL_CLIENT_CERT_PATH` and `SSL_CLIENT_KEY_PATH` must be set or start-up fails. They are used as the client certificate for provider calls only when `OUTBOUND_CLIENT_CERT` and `OUTBOUND_CLIENT_KEY` are not both set. |
| `SSL_CLIENT_CERT_PATH` | `None` | Path to the client certificate used for provider calls when `ENABLE_MTLS` is on (legacy). |
| `SSL_CLIENT_KEY_PATH` | `None` | Path to the matching private key when `ENABLE_MTLS` is on (legacy). |

### PII Redaction Engines
| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `ENABLE_TIER2_ENTROPY` | `True` | Enable Shannon entropy scanning for unstructured secrets. |
| `SHANNON_ENTROPY_THRESHOLD` | `4.5` | Minimum entropy bits/char to trigger detection. |
| `SYNTAX_HASHES` | `keep` | `keep` sends hashes in their own syntax (`sha256:<hex>` and other algorithm prefixes, image digests, `sha512-` integrity strings, git `commit`, `index` and `Merge:` lines, `commit <40 hex>` in a sentence, and a digest after its algorithm's name and a colon, as in `sha256 of the tarball: <hex>`) unchanged when they sit inside larger text with no key-like word or credential label near them. That includes a password hash written with its algorithm prefix. `redact` replaces them, as 1.12.0 did. The default was `redact` up to 1.12.0. A value that is only a hash, a hash after a key-like word or label, and bare hex are replaced either way. Settable per role. See [supported types](features/data-protection-pii-redaction/supported-pii-types.md). |
| `REDACT_LOOKALIKES` | `False` | Values that only look like a detected type are sent unchanged in request text: the user and host of a URL with a port on a private host name (`postgres://app@db.internal:5432`, a host ending in `.internal`, `.local`, `.lan` or `.svc`); an ordinary number of 7 to 13 digits (`1204500`, `HTTP 200 1534 ms`, `1500000 / 12`, `Order 857436502`); two groups of four digits standing alone (`Lot 2023-0441`); and a card-shaped number that starts no known card issuer's prefix and fails the Luhn check (`Batch code 6770657476441275`). A longer number that holds a valid card is not a lookalike when the card is a Visa, Mastercard, American Express, Diners Club, JCB, Discover, UnionPay, Maestro, Mir, RuPay or Switch card, is written in one run or in its usual groups joined by one space or one hyphen, and has one to four digits glued to its start or to its end (`14111111111111111`, `13782 822463 10005`): the whole number is replaced. Such a card is also replaced after or before separate groups of digits, such as a date. A card of another network, a card with digits glued to both ends or more than four glued to one end, and a card whose groups are joined in any other way (a space and a hyphen together, two spaces, another dash, a dot, a comma, a slash, a colon, a tab, a line break) can be sent in part or whole when other digits stand next to it (after a date, a card with one dash other than the hyphen between its groups is replaced whole or in part); see [`LIMITATIONS.md`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LIMITATIONS.md). A number is a phone number, and is replaced with no word near it, when it is written as one: with a `+` or an area code in parentheses, with a dash (`555-0132`), as 10 or 11 digits that fit a US or Canadian number (`4155550132`), with a trunk 0 (`07700900123`, `030 1234567`), or in the groups of a phone number (`415 555 0132`, `91 987 654 3210`, `0049 151 12345678`). A bare number in any other form can be a phone number too: seven or eight digits, `555 0132`, or a country code with no `+` (`31612345678`; one-run mobile numbers of India, the United Kingdom, Germany, France, Spain, Italy and China are replaced). It is replaced when a word says what it is: near it on its line (in the 48 characters before it or the 24 after it), as the heading of its column in a CSV, tab-separated or Markdown table, as a label on the line above it, or as the name of its JSON field in a tool call. The words are phone words (`phone`, `call`, `mobile`, `tel`, ...) and words for an identity, account or card number (`SSN`, `national id`, `account number`, `customer id`, `card`, ...), in English and in the usual labels of other languages. A column of plain counts under such a heading (`Mobile` in a table of visits) is replaced too. A nine-digit number may be an SSN, so a tax or payment word (`tax`, `payment`, `billing`, ...) counts too, in all of these places. A number found this way is replaced in every text of the request and in later requests of the session, where it is written the same and stands alone. A short answer of the user (up to 60 characters) is also judged by the words of the sentences that ask in the model's last message before it: "What is your SSN?", then `536228147`. For two groups of four only a word near them on their line counts, a tax or payment word included. For the card shape a card word counts (`card`, `visa`, `payment`, ...). Two groups of four that are part of a longer run of digit groups are replaced as before. The same URL shape on a public domain (`smtp://alice@gmail.com:587`) is still replaced as an email. `True` replaces what 1.12.0 replaced. Local numbers of seven or eight digits, such as those of Hong Kong and Singapore (`2345 6789`), with no phone word are among the values this sends unchanged, so set `True` for that traffic. With `True`, the numbers in tables, logs and arithmetic are replaced too. New in 1.13.0. |
| `DETECT_IPV6_ADDRESSES` | `True` | Replace IPv6 addresses in text values and replies as `IP_ADDRESS` (since 1.10.0). `False` sends IPv6 addresses as 1.9 did and keeps IPv4 addresses replaced. `REDACTION_DISABLED_TYPES=IP_ADDRESS` turns off both. See [supported types](features/data-protection-pii-redaction/supported-pii-types.md). |
| `DETECT_EU_IDS` | `True` | Replace the numbers that name a person in some European countries (a codice fiscale, a DNI), each as a type of its own, in text values and replies. The label of a number stays. `False` sends them unchanged, as earlier versions did. `REDACTION_DISABLED_TYPES` turns off one type. The numbers and types are under personal numbers of European countries in [supported types](features/data-protection-pii-redaction/supported-pii-types.md). New in 1.18.0. |
| `DETECT_PASSWORDS` | `True` | Replace as `PASSWORD` the password of a URL with a user part (`scheme://user:PASSWORD@host`) in text values and replies (since 1.12.0), and the value after a password label (`DB_PASS=`, `password:`, `--password`, a JSON field named `password`) when `DETECT_LABELED_SECRETS` is on. `False` sends both unchanged, as earlier versions did. `REDACTION_DISABLED_TYPES=PASSWORD` does the same. See [supported types](features/data-protection-pii-redaction/supported-pii-types.md). |
| `DETECT_LABELED_SECRETS` | `True` | Replace the value after a password or key label in text values and replies: `PASSWORD` after `DB_PASS=`, `password:`, `--password`, `?password=`; `SECRET_KEY` after `API_KEY=`, `client_secret:`, `GITHUB_TOKEN=`, `--token`, `Authorization: Bearer`. The string of a JSON field named like one (`"password"`, `"api_token"`) in a request is replaced whole. The label stays; variables, templates, placeholders, paths and secret-store references are left alone. `False` sends those values as earlier versions did. |
| `DETECT_DATES_OF_BIRTH` | `True` | Replace as `DATE_OF_BIRTH` a date written right after a label that says it is a date of birth (`DOB`, `D.O.B.`, `date of birth`, `birth date`, `birthdate`, `birthday`, `born`, `born on`, and from 1.18.0 the like in German, French, Italian, Spanish, Dutch and Polish) in text values and replies. Only the date is replaced; the label stays. A date with no such label is left alone. `False` sends dates of birth unchanged, as earlier versions did. `REDACTION_DISABLED_TYPES=DATE_OF_BIRTH` does the same. See [supported types](features/data-protection-pii-redaction/supported-pii-types.md). |
| `DETECT_POSTAL_ADDRESSES` | `True` | Replace as `POSTAL_ADDRESS` a street address (house number, capitalised street name and street type, with a unit and a US city, state and ZIP code when they follow) and a post office box, in text values and replies. `False` sends them unchanged, as earlier versions did. `REDACTION_DISABLED_TYPES=POSTAL_ADDRESS` does the same. See [supported types](features/data-protection-pii-redaction/supported-pii-types.md). |
| `DETECT_VAT_NUMBERS` | `True` | Replace as `VAT_NUMBER` a VAT number of Germany, France, Italy, Spain, the Netherlands or Poland in text values and replies: with its country code (`DE111111125`), or right after a label that says what it is (`USt-IdNr.`, `N° TVA`, `P. IVA`, `NIF-IVA`, `btw-id`, `VAT number`). The label stays. `False` sends VAT numbers unchanged, as earlier versions did. `REDACTION_DISABLED_TYPES=VAT_NUMBER` does the same. See [supported types](features/data-protection-pii-redaction/supported-pii-types.md). New in 1.18.0. |
| `REDACTION_ALLOW_VALUES` | `""` | Values never replaced in text values, the fields `REFERENCE_FIELD_SCAN` reads (ids, model names, media URLs) and replies, comma-separated (a list in `config.yaml` or `policies.yaml`). A detection is kept only when its whole text equals an entry, with ASCII letters compared case-insensitively. `*@example.com` keeps every address at exactly that domain, and `*.internal.example.com` every host name ending in that suffix. A detection that holds or overlaps an allowed value is still replaced. Keys, tokens and encoded values are always replaced, and an entry shaped like one stops start-up. At most 1,000 entries of at most 256 characters; more stops start-up. Settable per role. See [values and types you keep](features/data-protection-pii-redaction/supported-pii-types.md#values-and-types-you-keep). |
| `DETECT_EUROPEAN_ADDRESSES` | `True` | Replace as `POSTAL_ADDRESS` also a street and house number as they are written in Germany, France, Italy, Spain, the Netherlands and Poland (`Lindenstraße 12`, `12 rue de la Paix`, `Via Roma 12`), with the flat, the postcode and the town when they follow, in text values and replies. `False` sends them unchanged, as earlier versions did, and keeps the US form replaced. `DETECT_POSTAL_ADDRESSES=False` turns off both. See [supported types](features/data-protection-pii-redaction/supported-pii-types.md). New in 1.18.0. |
| `SYSTEM_PROMPT_VALUES` | `one_way` | What the reply holds when the model repeats a value of the system prompt (`system`, `instructions`, `systemInstruction`, `preamble`, a system or developer message). `one_way`: the stand-in the provider got. `restore`: the value, as for a user message. With `restore`, whoever reads the reply can get any value of the system prompt, so use it only when the prompt holds no other person's data and no key or password. Settable per role. See [values of a system prompt](features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-system-prompt). |
| `DETECT_OTHER_EU_VAT_NUMBERS` | `True` | Replace as `VAT_NUMBER` also the VAT numbers of the 21 EU member states that `DETECT_VAT_NUMBERS` does not name, in text values and replies: with the country code and a right check digit (`ATU10223006`), or after a label that says what it is (`OIB`, `CVR`, `DIČ`, `ΑΦΜ`, `VAT number`). The label stays. `False` sends them unchanged, as earlier versions did. `DETECT_VAT_NUMBERS=False` turns off both. See [supported types](features/data-protection-pii-redaction/supported-pii-types.md). New in 1.18.0. |
| `TOOL_DESCRIPTION_VALUES` | `one_way` | What the reply holds when the model repeats a value of a tool description (every `description` and `title` inside `tools` and `functions`). `one_way`: the stand-in the provider got. `restore`: the value, as for a user message. With `restore`, whoever reads the reply can get any value of the tool descriptions, so use it only when they hold no other person's data and no key or password. Settable per role. See [values of a tool description](features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-tool-description). |
| `DETECT_NATIONAL_PHONES` | `True` | Replace as `PHONE` also a phone number written the national way, with no country code, of Germany, France, Italy, Spain, the Netherlands and Poland, in text values and replies: some forms by their groups (`06 12 34 56 78`), the others with a word near them that says it is a phone number (`Cellulare 347 1234567`). `False` sends them as earlier versions did. See [supported types](features/data-protection-pii-redaction/supported-pii-types.md). New in 1.18.0. |
| `REDACTION_DISABLED_TYPES` | `""` | Entity types not replaced in text values, the fields `REFERENCE_FIELD_SCAN` reads and replies, comma-separated (a list in `config.yaml` or `policies.yaml`), by their exact names (`EMAIL`, `PHONE`, `IP_ADDRESS`, a custom pattern name). An unknown name stops start-up and the line lists the valid names. Turning off a key or token type sends those keys to the provider, and start-up logs a warning naming it. Settable per role. |
| `DETECT_ID_DOCUMENTS` | `True` | Replace the number of a passport (`PASSPORT_NUMBER`) and of a national identity card (`ID_CARD_NUMBER`) after a label that says what it is, in English, German, French, Italian, Spanish, Dutch or Polish (`Reisepass-Nr.`, `carta d'identità n.`), in text values and replies. The label stays. `False` sends them as earlier versions did. See [supported types](features/data-protection-pii-redaction/supported-pii-types.md). New in 1.18.0. |
| `ENABLE_TIER3_ONNX_NER` | `False` | Enable local ONNX BERT-NER processing. |
| `ONNX_MODEL_PATH` | `None` | Path to the ONNX model weights, with `tokenizer.json` beside them. With `ENABLE_TIER3_ONNX_NER` on, a model that cannot be loaded and run stops the start. |
| `ONNX_MAX_WINDOWS_PER_TEXT` | `64` | The longest text the local name model reads, in overlapping windows of 512 tokens. 64 windows hold 28,608 tokens: about 128,000 characters of English, 48,000 of JSON or 28,600 of Chinese. A request with a longer text is refused with `HTTP 413` (`scan_budget_exceeded`) under `FAIL_CLOSED`; under `FAIL_OPEN` it is forwarded with only the names in those windows replaced, and a WARNING is logged. Overridable per virtual key. See [long texts](features/data-protection-pii-redaction/tier-3-quantized-onnx-bert-ner.md#long-texts). |
| `ONNX_ALLOW_SPINNING` | `None` | Whether the idle threads of the local name model keep processor cores busy for a short time after each text, waiting for the next one, before they sleep. Unset or `false`: they sleep at once, with one worker and with several. Set `true` for one worker with spare CPUs that mostly gets one request at a time, when the lowest latency of a lone request matters. Read at start-up. See [idle threads](features/data-protection-pii-redaction/tier-3-quantized-onnx-bert-ner.md#idle-threads) for the measured trade. |
| `NER_PLUGIN_URL` | `None` | A name-detection service you run inside your network (Presidio's `/analyze`, spaCy, your own). Turns name redaction on without an ONNX file. It receives request text before redaction, so the proxy refuses a host outside private ranges unless `NER_PLUGIN_ALLOW_PUBLIC_HOST=true`. See [Bring Your Own Name Model](features/data-protection-pii-redaction/bring-your-own-name-model.md) for the contract and the other `NER_PLUGIN_*` settings. |
| `NER_PLUGIN_ON_ERROR` | `refuse` | When the name service fails: `refuse` answers the request 503 and forwards nothing; `warn` forwards it with every other redaction but no name redactions. |
| `CUSTOM_REGEX_PATH` | `None` | Path to `custom_regex.yaml` for Bring-Your-Own-Regex rules. |
| `CUSTOM_REGEX_ON_ERROR` | `refuse` | When `CUSTOM_REGEX_PATH` is set but the file is missing, cannot be read, is empty, has a top-level key other than `custom_patterns`, `profiles` and `tenant_mappings`, or has an entry the proxy cannot use: `refuse` stops the start with one line naming the file and the entry (exit status 2); `warn` logs that line and starts with the entries that did load. Up to 1.8.0 the proxy always started. See [custom rules](features/data-protection-pii-redaction/bring-your-own-regex-byor-custom-rules.md). |
| `ENABLE_SYNTHETIC_SWAPPING` | `True` | Replace detected entities with format-preserving synthetic data. |
| `PHONE_STAND_IN_KEEPS_PREFIX` | `False` | Which digits of a phone number stay in its synthetic stand-in. Off: none. The stand-in is written like the number, with every digit drawn, the country code too. On: the country code stays, and outside the US and Canada also the `0` before a national number and one national digit. The provider then sees the country and often whether it is a mobile number; for `+33 1`, `+81 3`, `+61 2` and `+353 1` it sees the whole area code. Read for new values only: a session keeps the stand-ins it has. Settable per role in `policies.yaml`; no request header sets it. |
| `SHIELD_DEFAULT_MASKING_MODE` | `SYNTHETIC` | The default masking strategy (`SYNTHETIC`, `STRUCTURAL_TAG`, `SCRUB`, `HMAC`, `STATELESS_CRYPTO`), in any case. Any other word stops the start. `HMAC` needs `SHIELD_WATERMARK_SECRET` and `STATELESS_CRYPTO` needs `SHIELD_ENCRYPTION_KEY`: without it the proxy does not start. |
| `ENABLE_RESPONSE_PII_REDACTION` | `False` | Redact personal data in the reply that no stand-in of the session stands for, before the reply reaches the client: values the model produced itself. A value the proxy replaced in the request is restored, not redacted. An ordinary number or a hash that this request sent unchanged (`REDACT_LOOKALIKES`, `SYNTAX_HASHES`) stays when the reply repeats it as written: `Order 857436502`. The same number is redacted when it is not in the text of this request, for example when only an earlier turn held it and the client does not send that turn again. In JSON text, such as tool-call arguments, a marker in the place of a number is written as a JSON string (`{"order_id": "[PHONE_REDACTED]"}`). Off by default because a value the model rephrases rather than quotes is redacted and not restored. Sealed reasoning fields (a thinking `signature`, `redacted_thinking` `data`, Responses `encrypted_content`, Gemini `thoughtSignature`, encrypted `reasoning_details`) are never rewritten, so a client can replay the turn; before 1.8.0 they could be. The request path is redacted either way. The benchmark's response-split profile finds no leak only with this on. Its full pass also asks that every value comes back to the caller, and for that it needs `SYSTEM_PROMPT_VALUES=restore` and `TOOL_DESCRIPTION_VALUES=restore` as well. Read what those two expose before you set them. With it on, a streamed reply carries no `logprobs`, and a whole reply loses them where its text was changed, because they repeat the text token by token. With reply scanning on, pictures and sound in chat, Responses, images-endpoint and Gemini replies arrive as the provider sent them; at other places they, some links and some ids can still be changed, see "Before you choose `strict`" under [How strict: profiles](#how-strict-profiles). `SHIELD_FAILURE_MODE` says what happens when the scan fails. |
| `RESPONSE_PII_SCAN_WINDOW` | `64` | Characters held back at the end of each chunk of a streamed reply when `ENABLE_RESPONSE_PII_REDACTION` is on, so a value cannot be split across two chunks and escape the scan. From 16 to 4096. |
| `RELAY_UPSTREAM_ERROR_MESSAGES` | `True` | When the provider answers 4xx or 5xx, the client gets the provider's reason (`Upstream provider answered HTTP 401: Incorrect API key provided: [REDACTED] ...`) with every credential the proxy sent removed, the text scrubbed one-way by the PII engine and cut at 512 characters, plus the provider's `type` and `code` under `error.upstream`. Every other member of the provider's error body (OpenRouter's `error.metadata`, Google's `error.details`, Anthropic's `request_id`) comes back in the provider's own place, with the same credentials and personal data removed. Placeholders the provider quotes from the request are not restored in an error, and an id that looks like a key or a phone number is redacted. The members `id`, `object`, `model`, `role`, `type`, `finish_reason`, `index` and `created` are not scanned for personal data, as in a normal reply. Neither are the names of members, numbers, sealed values (`encrypted_content`, `thoughtSignature`) and OpenRouter's `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`. If the scan fails, the added members are left out. A body over 64 KiB comes back as the message only. Off, the error body holds only the status and `Failed to communicate with upstream provider.` The provider's rate-limit headers are still passed on unless `HIDE_UPSTREAM_RATE_LIMIT_HEADERS` is on. |
| `UPSTREAM_ERROR_GENERIC_TYPE` | `False` | Off, a relayed provider error keeps the provider's own `type`, `code` and `param` (scrubbed like the message) in their places in the error body, so an SDK can tell `rate_limit_exceeded` from `insufficient_quota`. `error.upstream` is still there. On, `type` is `upstream_error` and `code` is the HTTP status, as in 1.8.0. The provider's other members are left out. |
| `HIDE_UPSTREAM_RATE_LIMIT_HEADERS` | `False` | Off, an error reply from the provider keeps its `retry-after`, `retry-after-ms`, `x-should-retry`, `x-ratelimit-*`, `anthropic-ratelimit-*` and `request-id` headers. No other provider header is passed on with an error. A value is passed on only when it is 1 to 128 characters of letters, digits, space and `_ . , : ; = / + -`, and does not contain a credential the proxy sent upstream for that request (the `Authorization`, `x-api-key`, `x-goog-api-key` or `api-key` value) or one of the provider keys set in its settings (`UPSTREAM_API_KEY`, `FALLBACK_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`). The values are not scanned for personal data: short free text such as a name or a number passes. On, error replies carry none of them, as in 1.8.0. The provider's `x-request-id`, on any reply, comes back as `X-Upstream-Request-ID`: `X-Request-ID` stays the proxy's own id, the one in its audit log. |
| `ENABLE_DEEP_PAYLOAD_REDACTION` | `True` | Walk fields outside the known request shapes: `metadata`, `response_format`, and any field this proxy does not know by name. Turning it off lets those fields reach the provider unredacted. Message text of every provider shape the proxy routes (including Gemini `contents` and `systemInstruction`, Cohere `message`, `chat_history`, `preamble` and `documents`, and Bedrock `inputText`), tool definitions in `tools`, `functions` and Bedrock Converse `toolConfig`, Cohere v1 `tool_results`, and `user` are redacted either way (`toolConfig` and `tool_results` since 1.13.0). Since 1.13.0 a conversation nested in one of those fields (a list of messages in `messages`, `contents` or `chat_history`) is redacted either way too, at any depth. Before 1.8.0, turning it off also left the Gemini, Cohere and Bedrock fields unredacted. |
| `PAYLOAD_PROTECTED_KEYS` | `""` | Extra JSON keys deep redaction must never rewrite, comma separated, added to the built-in structural set (`model`, `type`, `format`, `$ref`, and similar). A key listed here is skipped whole, never scanned. Per-role equivalent: `payload_skip_keys`. A built-in key that holds an object or a list, such as a structured-output schema under `format`, is scanned like other data; 1.8.0 sent it unscanned. A string under a built-in key gets the structured scan of `REFERENCE_FIELD_SCAN`. List the key here to send it unscanned again. |
| `REFERENCE_FIELD_SCAN` | `structured` | How identifiers, type tags, model names, signatures and the text fields of a media payload are read: tool call and item ids, tool names, `type`, `role`, `model`, an image URL, a `file_id`. `structured` reads them with the structured detectors only (email, SSN, card with a valid check digit, IBAN, AWS key ids, OpenAI and Anthropic keys, GitHub and Slack tokens, JWTs, private keys; a bare digit run inside a longer value is an id, not a card), and a value written there is replaced. Bytes (`data`, `file_data`, a signature, a `data:` URL) go out unchanged when they are encoded binary; otherwise `data` and `file_data` are scanned as text. `off` forwards all of them as sent, as 1.11.0 did. `PAYLOAD_PROTECTED_KEYS` and `payload_skip_keys` still skip a key whole. Overridable per virtual key. See [Identifiers, type tags and media](features/data-protection-pii-redaction/request-field-coverage.md#identifiers-type-tags-and-media). |
| `PAYLOAD_MAX_REDACT_STRING_LENGTH` | `8192` | Applies to blobs only, outside a field known to hold media: a base64 `data:` URI, or a string longer than this that behaves like encoded binary (one base64 alphabet throughout, both letter cases, at most 30 percent digits, the same length on every wrapped line, a valid base64 length, and sample windows that decode to bytes that are not mostly printable text). Only its first and last 256 characters are inspected. Everything else is text and is scanned in full whatever its length: message text in every provider shape, tool-call arguments, tool results, and lists of numbers or identifiers one per line. |
| `UNMAPPED_BLOB_POLICY` | `warn` | What happens to such a blob (a base64 `data:` URI counts only when its payload is binary; a `data:` URI holding text is scanned, and refused under `block`). `skip` forwards it silently, `warn` forwards it and writes a signed audit record naming the JSON path (a blob whose edges carry PII is replaced, not forwarded), `block` rejects the request with `HTTP 413`. Media in known media fields (`image_url`, `input_audio`, `file`, a base64 `source`) is not a blob: encoded binary there goes out unchanged, text there is scanned (see `REFERENCE_FIELD_SCAN`). A file sent as base64 without a `data:` prefix in a Responses `input_file` or Ollama `images`, and a Bedrock Converse file, have their own rules, also for what `block` refuses: see [Request field coverage](features/data-protection-pii-redaction/request-field-coverage.md#blobs). |
| `DOCUMENT_SCAN` | `off` | Read the text of PDF and Word (`.docx`) documents a request carries inline (an Anthropic `document` block with a base64 source, an OpenAI `file` part, a Responses `input_file`, a Gemini `inlineData` part, a Bedrock Converse `document` block with `bytes`) and scan it like message text. `off` sends them as they are. `redact` sends a document in which nothing is found byte for byte and replaces one with personal data by its redacted text (its layout and pictures are not sent). `block` refuses a request whose document holds personal data with `HTTP 400` (`document_refused`). Needs pypdf (the `documents` extra; the container image has it). Text in pictures is not read. Overridable per virtual key. See [PDF and Word Documents](features/data-protection-pii-redaction/pdf-and-word-documents.md). |
| `DOCUMENT_SCAN_UNREADABLE` | `refuse` | With `DOCUMENT_SCAN` on, a PDF or Word document whose text cannot be read in full (encrypted, over a limit below, a page that is only a picture, embedded files, a file that does not parse): `refuse` answers `HTTP 400` (`document_refused`) and sends nothing, `forward` sends it as it is and logs a warning. Overridable per virtual key. |
| `DOCUMENT_SCAN_MAX_BYTES` | `10485760` | Largest document, in bytes after base64 decoding, that `DOCUMENT_SCAN` reads. A larger one is unreadable. |
| `DOCUMENT_SCAN_MAX_PAGES` | `500` | Most pages of a PDF that `DOCUMENT_SCAN` reads. A longer one is unreadable. |
| `DOCUMENT_SCAN_TIMEOUT_SECONDS` | `10` | Most time spent reading one document's text, checked between pages. A slower one is unreadable. |
| `PAYLOAD_MAX_SCAN_CHARS` | `10485760` | The most characters of request text one request may pass through the detectors, on every route that scans request text (the provider routes for any method and body type, `/v1/guard/redact`, `/v1/mcp`, `ext_proc`). A request past it is rejected with `HTTP 413` (`scan_budget_exceeded`) and nothing is forwarded, under `FAIL_OPEN` too. Text scanned on the way back (provider replies, upstream error messages, MCP tool results) is not counted. Characters are counted after Unicode normalization, once per scan; the default admits any body `MAX_PAYLOAD_SIZE_BYTES` admits, except text that normalization lengthens or that is scanned twice. Lower it to bound the CPU time one request can cost (on a laptop about 0.3 to 0.7 s per MB of plain prose, and about 1 to 6 s per MB of text dense with values, such as a log or an export full of keys, addresses or card numbers). See [the scan budget](features/data-protection-pii-redaction/request-field-coverage.md#scan-budget). |
| `REQUEST_HEADER_PII_POLICY` | `redact` | What happens to personal data in a request header the proxy forwards to the provider. `redact` replaces each detected value with a fixed marker such as `[REDACTED_EMAIL]`, never restored, and writes a `REQUEST_HEADER_PII` audit record naming the header and entity type. `block` rejects the request with `HTTP 400` (`request_header_pii`) and forwards nothing. `pass` forwards header values unscanned, as 1.7.3 did. Credential and protocol headers are never scanned. See [request headers](features/data-protection-pii-redaction/request-field-coverage.md#request-headers). |
| `REQUEST_HEADER_SCAN_EXEMPT` | `""` | Comma-separated header names forwarded unscanned, added to the built-in credential and protocol headers. A trailing `*` matches a prefix (`x-my-gateway-*`). |
| `REQUEST_HEADER_PAYMENT_NAMES` | `""` | Comma-separated header names to treat as payment headers, added to names with a `card`, `cc`, `pan`, `payment` or `credit` segment. A trailing `*` matches a prefix. A card number written as bare digits is redacted (or blocked) only in a payment header; in other headers a whole-value one is forwarded and reported with a `REQUEST_HEADER_POSSIBLE_CARD` audit record. |
| `FORWARD_SESSION_ID_HEADER` | `False` | Forward `X-Session-ID` to the provider, scanned like any other header. 1.7.3 forwarded it unscanned. Turn it on when a gateway or Envoy route behind the proxy reads it. |
| `REQUEST_HEADER_FORWARD` | `scan` | Which request headers reach the provider. `scan` forwards every header except the proxy's own and hop-by-hop headers, after the scan `REQUEST_HEADER_PII_POLICY` describes (the behaviour before 1.9.0). `allowlist` forwards only credential headers, protocol headers, `x-amzn-*` headers, headers an AWS SigV4 signature covers, `REQUEST_HEADER_SCAN_EXEMPT` and `REQUEST_HEADER_FORWARD_ALLOW` names, removes every other header (`User-Agent` and gateway headers such as `x-portkey-*` included) and writes one `REQUEST_HEADER_NOT_FORWARDED` audit record per removed name. Applies to `ext_proc` too. Overridable per virtual key. See [allowlist mode](features/data-protection-pii-redaction/request-field-coverage.md#allowlist-mode). |
| `REQUEST_HEADER_FORWARD_ALLOW` | `""` | Comma-separated header names forwarded under `REQUEST_HEADER_FORWARD=allowlist`. A trailing `*` matches a prefix. They are still scanned. |
| `REQUEST_PATH_PII_POLICY` | `redact` | Personal data in the URL path and query, on the provider routes and in `ext_proc` (`:path`), and in the path and query of a client's `X-Upstream-Base-Url` or `X-Shield-Fallback-Url`. Each path segment, query name and query value is scanned on its own; a piece of digits only is an id, except a query value under a payment, SSN or phone name (`card=`, `ssn=`, `phone=`), which is checked as one. `redact` replaces a piece with `REDACTED_<TYPE>` (on the provider routes a query pair with one is dropped) and writes one `REQUEST_PATH_PII` audit record per URL part. `block` answers `HTTP 400` (`request_path_pii`). Under both, a URL with more than 128 pieces or 8,192 characters is answered `HTTP 414` (`request_path_pii`) and a detector error `HTTP 503`; the values of signed-URL parameters (GCS, S3, Azure SAS, CloudFront) and of `key=`, `token=` and `access_token=` are forwarded unscanned, and known key and token formats are hidden in log lines. `pass` forwards the URL as sent and logs it as 1.8.0 did. Overridable per virtual key. See [URL path](features/data-protection-pii-redaction/request-field-coverage.md#url-path). |
| `REQUEST_QUERY_PAYMENT_NAMES` | `""` | Comma-separated URL query names to treat as payment names, added to names with a `card`, `cc`, `ccn`, `pan`, `payment` or `credit` part. A trailing `*` matches a prefix. Under `REQUEST_PATH_PII_POLICY` a digits-only query value is checked as a card number only under a payment name; elsewhere it is an id. Overridable per virtual key. See [URL path](features/data-protection-pii-redaction/request-field-coverage.md#url-path). |
| `QUERY_FORWARD` | `allowlist` | Which URL query parameters the provider routes forward. `allowlist` forwards only the named parameters (the built-in list such as `alt`, `api-version`, `beta`, `limit`, `after`, `pageToken`, each with a value shape, plus `QUERY_FORWARD_ALLOW`) and drops the rest of the query. A named parameter whose value is longer than 256 characters, holds `&`, `%` or a control character, matches a known key format, has personal data the identifier rules find, holds a card number, does not have its name's shape (a cursor or id also must not be only digits or an IPv4 address), or comes after the first 32 named pairs or the first 256 pairs is dropped (a query over 256 KiB forwards nothing) with a `QUERY_PARAMETER_DROPPED` audit record (name and reason, never the value). A random-looking secret or a name in a cursor or id parameter cannot be told from a cursor and is forwarded: keep secrets and personal data out of query parameters. `none` drops the whole query, as 1.8.0 did. `ext_proc`, `/v1/mcp` and `/v1/guard/redact` are unchanged. Overridable per virtual key. See [URL query](features/data-protection-pii-redaction/request-field-coverage.md#url-query). |
| `QUERY_FORWARD_ALLOW` | `""` | Comma-separated query parameter names (a list in `policies.yaml`) forwarded under `QUERY_FORWARD=allowlist`, added to the built-in list. Case-sensitive. Their values get every check but the shape. Not built in: `filter` (free text that can hold a name), `metadata[...]`, `readMask`, `orderBy`, `upload_id`, `upload_protocol`, `search`, `created_after`, OpenRouter's `id`; add one here if a call needs it. A name that carries a credential is refused at start-up and ignored in `policies.yaml`: a name with a part such as `key`, `sig`, `pwd`, `otp`, `code` or `auth`, or holding `token`, `secret`, `password`, `session`, `cookie` and the like (so `country_code` and `tokenizer` are refused). See [URL query](features/data-protection-pii-redaction/request-field-coverage.md#url-query). |
| `MCP_KEY_PII_POLICY` | `redact` | Object keys in the params of an MCP call on `/v1/mcp`. `redact` scans each key with the request body key rules, replaces one with a detection by a stand-in, and counts keys toward `PAYLOAD_MAX_SCAN_CHARS`. `pass` forwards keys as sent and does not count them, as 1.8.0 did. Values are scanned either way. Overridable per virtual key. |
| `CANARY_TOKEN` | unset | The canary string used when `ENABLE_CANARY_TRIPWIRE` is on. Unset, a random one (`[SHIELD_TRIPWIRE_...]`) is made at start-up. `SHIELD_WATERMARK_SECRET` must be set when the tripwire is on. |
| `AST_BRACKET_MULTIPLIER` | `10` | In the stateless masking engine, a JSON body with more than `AST_MAX_DEPTH` times this many `{` and `[` characters in total is rejected before it is parsed. |

#### Rolling out deep redaction

Deep redaction is on by default because a passthrough proxy forwards every field, so
any field left unwalked is egressed. Two settings control what it costs.

Start on `UNMAPPED_BLOB_POLICY=warn`. Every blob in an unclaimed field is forwarded
and audited as `UNMAPPED_BLOB_FORWARDED` with its JSON path. Long text is not a blob:
it is scanned in full and never reported here. Collect those paths, add
them to the owning role's `payload_skip_keys`, then move to `block` once the audit
trail is quiet.

`UNMAPPED_BLOB_POLICY`, `PAYLOAD_MAX_REDACT_STRING_LENGTH` and `PAYLOAD_MAX_SCAN_CHARS`
can be set per role in `policies.yaml`, so one tenant can run on `block` while another is still onboarding.

Raising `PAYLOAD_MAX_REDACT_STRING_LENGTH` past your largest attachment is the one
change here that visibly slows the proxy, because the walk then scans base64 that no
text detector can match. Measure it on your own payload shapes:

```bash
python benchmarks/payload_walk_latency.py --turns 200 --image-mb 4
```

The `blob cost` column is what raising the ceiling would cost you. These are local
microbenchmarks; they exclude network, TLS and model time, so use them to compare
settings against each other rather than as an end-to-end latency figure.

### Cryptography & Auditing
| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `SHIELD_ENCRYPTION_KEY` | `None` | 256-bit AES-GCM key used for `STATELESS_CRYPTO` masking and stream digest receipts. Without it no stream digest receipt is written (one warning at the first stream). Generate one with `python -c "import secrets; print(secrets.token_hex(32))"`. The proxy does not start on a key that is one byte repeated or an example published in this repository. A key shorter than 32 bytes starts with one error line at every start, and `STATELESS_CRYPTO` refuses it. |
| `AUDIT_DURABILITY` | `best_effort` | Durability mode (`best_effort`, `durable`, `required`). |
| `AUDIT_DURABLE_PATH` | `None` | File path for append-only JSONL logs (required for durable modes). |
| `AUDIT_SIGNING_KEY_FILE` | `None` | Path to Ed25519 private key for signing audit logs. A file that cannot be read or holds no such key stops the start. |
| `AUDIT_SIGNING_PRIVATE_KEY` | `None` | The same key as a value: a PEM with its line breaks, or a 32-byte seed in base64 or hex. `AUDIT_SIGNING_KEY_FILE` wins when both are set. A value that is not such a key stops the start. With both unset (or empty), the proxy signs with a key it makes at each start, and logs one warning. |
| `AUDIT_SESSION_ID` | `auto` | How audit records name the client's `X-Session-ID`. `auto` writes an id made only of letters, digits and `._:-` (at most 128 characters) with no finding under the header rules as sent, which includes bare digit runs, IP addresses and dotted names such as `john.smith`, and any other id (a formatted phone number on its own or joined to other text, as in `cust-415-555-0100`) as `sid-` plus 16 hex characters of an HMAC-SHA256 under a key derived from the audit signing key. `digest` hides every id. `raw` writes the id as sent, as 1.8.0 did. Applies to the stream digest receipt too. Without a configured signing key the digest of one id differs between processes, workers, replicas and restarts. Overridable per virtual key. See [session ids in audit records](features/data-protection-pii-redaction/request-field-coverage.md#session-ids-in-audit-records). |
| `AUDIT_ENQUEUE_TIMEOUT_SECONDS` | `5.0` | With `AUDIT_DURABILITY` set to `durable` or `required`, the longest the proxy waits to put an audit record in the queue and to get the acknowledgement that it was saved. Past it an error is raised. |

### Distributed State & Resiliency
| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `REDIS_URL` | `None` | Connection string for Redis (used for distributed state and rate limiting). Set it whenever more than one process serves the same clients; see [More than one replica](#more-than-one-replica). |
| `STORED_VALUES_ENCRYPTION_KEYS` | `None` | From 1.18.0: 256-bit keys, in hex or base64 and separated by commas, for the real values that the proxy stores in Redis. The first key encrypts, all of them decrypt. Unset, the values are stored in clear text. `none` in the first place stores new values in clear text and still reads encrypted ones, for the first step with several replicas. A key that cannot be used stops the start. It is for the whole proxy, so a role of the policies file cannot hold it. See [encrypt the stored values](features/data-protection-pii-redaction/stateless-redis-ttl-vault.md#encrypt-the-stored-values). |
| `EXPECTED_REPLICAS` | `1` | Most copies of the proxy that serve the same clients: pods, ECS tasks or hosts behind one load balancer. The proxy cannot count them itself; the Helm chart sets it from `replicaCount`, or `autoscaling.maxReplicas` with the HPA. Above 1 without `REDIS_URL`, start-up follows `SHARED_STATE_CHECK`. |
| `SHARED_STATE_CHECK` | `warn` | What the proxy does at start-up when `EXPECTED_REPLICAS` or `WORKERS` is above 1 and `REDIS_URL` is not set: `warn` logs one warning and starts, `refuse` stops with one line and exit status 2. |
| `SESSION_TTL_SECONDS` | `3600` | Expiration time (in seconds) for stateful PII mappings, counted from the last request of the session. For requests with `X-Session-ID`; those of `KEEP_VALUES_FOR_NEXT_TURN` have `NEXT_TURN_VALUES_SECONDS`. A client that stops a streamed reply does not end its session. |
| `MAX_SESSION_VAULTS` | `10000` | Most session vaults the in-memory cache holds. Past it the least recently used one is dropped. The replies kept for `KEEP_VALUES_FOR_NEXT_TURN` have the same limit, counted apart, and may take 32 MiB of memory in each process, and their markers up to 12 MiB more. Callers share these limits fairly: past one, the caller that holds the most loses its least recently used reply. A request that names it is then refused (`EXPIRED_TURN_POLICY`). |
| `KEEP_VALUES_FOR_NEXT_TURN` | `True` | Keep the values of a Responses API request without `X-Session-ID` for `NEXT_TURN_VALUES_SECONDS`, so a later request that names its reply in `previous_response_id` gets them restored. The real values are kept like those of a session: in Redis with `REDIS_URL`, in clear text unless `STORED_VALUES_ENCRYPTION_KEYS` is set, else in memory. After a change to `false`, values kept before are not used and expire on their own. Nothing is kept for a request with `"store": false`. See [follow-up turns](features/data-protection-pii-redaction/stateless-redis-ttl-vault.md#follow-up-turns-without-a-session-id). |
| `NEXT_TURN_VALUES_SECONDS` | `28800` | How long the values of `KEEP_VALUES_FOR_NEXT_TURN` are kept after their last use (8 hours). `SESSION_TTL_SECONDS` does not change it. A lower value keeps real values for less time, and refuses a conversation after a shorter pause. |
| `EXPIRED_TURN_POLICY` | `refuse` | What happens to a Responses API request that names an earlier reply whose values the proxy kept and no longer has. `refuse`: `HTTP 400` (`earlier_turn_expired`), nothing is forwarded. `answer`: it is answered with the header `X-Shield-Previous-Response: unknown`, and a made-up value in the reply can look real. A reply the proxy never saw, for example from before it was installed, is answered with that header under both. A request that fetches or cancels a stored reply whose values are not known is never refused: under `refuse`, personal data in that reply shows as markers such as `[EMAIL_REDACTED]`. See [replies that are fetched later](features/data-protection-pii-redaction/stateless-redis-ttl-vault.md#replies-that-are-fetched-later). |
| `EXPIRED_TURN_MARKER_SECONDS` | `2592000` | How long the proxy remembers that a reply had values, for `EXPIRED_TURN_POLICY` (30 days). It keeps a hash of the reply's id, the caller's key fingerprint and its role, without a value or an id in clear, keyed with `SHIELD_ENCRYPTION_KEY` when that is set. Without that key, someone who can read the store and knows the reply id, the key fingerprint and the role can confirm that this reply had values. In Redis with `REDIS_URL`, else in memory, where a restart loses it. At least `NEXT_TURN_VALUES_SECONDS` is used. `KEEP_VALUES_FOR_NEXT_TURN=false` turns markers off. |
| `VAULT_MAX_ENTRIES_PER_SESSION` | `10000` | Most distinct values one session vault may hold, in memory or in Redis. A request that would add one more gets `HTTP 413` (`vault_entry_limit_exceeded`) and nothing is forwarded, on the provider routes (`FAIL_OPEN` included) and `/v1/guard/redact`. A request without `X-Session-ID` has its own vault with the same limit. `0` means no limit, as before 1.8.0. Settable per role. The default admits 1,000,000 characters with one value every 100 characters, or a full default `/v1/guard/redact` batch (8,000,000 characters) with one value every 800 characters. Start a new session id for unrelated work rather than raising it. |
| `SCAN_CACHE_ENABLED` | `False` | Scan a string only the first time a session sends it. On, a request to a provider route with `X-Session-ID` keeps, for each string it scanned, where the detectors found a value: the offsets and the type names, and how many values `REDACTION_ALLOW_VALUES` kept. It never keeps the text, a value or a token. When the session sends the same string again, the proxy reads the values from the request at those offsets and replaces them through the session vault as a scan would, so the provider receives the same bytes in every masking mode. The string still counts toward `PAYLOAD_MAX_SCAN_CHARS`. A change to the detector settings, the custom patterns, the key's role, the masking mode or the version means the string is scanned again. One session never uses another session's or another key's entries. Only string values of JSON request bodies use the cache. Headers, the query, object keys, strings shorter than 32 characters, plain-text bodies, requests without `X-Session-ID`, `/v1/guard/redact`, `/v1/mcp`, `ext_proc`, JSON-RPC messages that take the stateless branch, and the `FAIL_OPEN` fallback are always scanned in full. A JSON-RPC message under `SCRUB` or `HMAC` masking, or streamed with `ENABLE_RESPONSE_PII_REDACTION` on, takes the normal walk and uses the cache like any other JSON body. Settable per role. Metrics: `llm_shield_scan_cache_hits_total`, `llm_shield_scan_cache_misses_total`, `llm_shield_scan_cache_stores_skipped_total{reason}`. Measured on one laptop, later turns of a session took 113 ms without the cache and 23 ms with it at 200 messages, and 520 ms and 82 ms at 800 messages (see [Coding agents](coding-agents.md#added-time); reproduce with `benchmarks/scan_cache_latency.py`). |
| `SCAN_CACHE_MAX_BYTES` | `33554432` | Memory the scan cache of one process may use, in bytes (32 MiB). Past it the least recently used entries are dropped; entries unused for `SESSION_TTL_SECONDS` are dropped too. An entry takes about 400 bytes plus 20 per value found. `0` turns the cache off. Not read from a role. Metrics: `llm_shield_scan_cache_bytes`, `llm_shield_scan_cache_entries`, `llm_shield_scan_cache_evictions_total{reason}`; a high `size` eviction rate means this value is too small. |
| `ENABLE_RATE_LIMITING` | `False` | Enable Redis-backed token bucket rate limiting, on the provider routes, `/v1/guard/*` and `/v1/mcp`. |
| `RATE_LIMIT_RPM` | `6000` | Maximum requests per minute per virtual key. |
| `RATE_LIMIT_LOCAL_CACHE_MAXSIZE` | `50000` | Most in-memory rate limit buckets one process keeps. They are used when `REDIS_URL` is unset, or while Redis fails. Past it the least recently used bucket is dropped. |
| `RATE_LIMIT_LOCAL_CACHE_TTL_SECONDS` | `3600` | Seconds an in-memory rate limit bucket is kept. |
| `GUARD_STREAM_RATE_LIMIT_RPM` | unset | Calls per minute per virtual key to `/v1/guard/rehydrate/stream`, which a gateway makes once per streamed chunk. These calls have their own bucket and do not use up `RATE_LIMIT_RPM`. Unset means ten times `RATE_LIMIT_RPM`. In 1.8.0 each call took a request token, so a long stream was cut part-way; to hold stream calls to the request numbers again, set this and the burst below to the values of `RATE_LIMIT_RPM` and `RATE_LIMIT_BURST` (they still use their own bucket). |
| `GUARD_STREAM_RATE_LIMIT_BURST` | unset | Burst size of that bucket. Unset means ten times `RATE_LIMIT_BURST`. |
| `MAX_RETRIES` | `3` | Maximum retries of the same provider. Retried: a connection error, a connect timeout, and a provider 408 or 5xx other than 529. A call that was sent and then passed `HTTP_TIMEOUT_SECONDS` or `UPSTREAM_ATTEMPT_TIMEOUT_SECONDS` is not sent to the same provider again, because the provider may still be working on it and bill each one: the client gets the timeout error, after a configured `FALLBACK_BASE_URL` is tried. A 408 or 5xx is not retried when the provider sends `x-should-retry: false`; with `retry-after-ms` or `retry-after` each wait is at least that long, and a value over 10 seconds ends the retries: the client gets the reply, after a configured `FALLBACK_BASE_URL` is tried. Each wait is then at most 10 seconds, so with the default `MAX_RETRIES` a request can wait up to 30 seconds per provider, and up to 60 seconds when `FALLBACK_BASE_URL` is set. Not retried: any other 4xx (such as 400, 404, 409, 415 or 422), which goes back to the client at once with the provider's status, body and retry headers. A 3xx is not retried either: the proxy does not follow redirects. A provider 429 or 529 is not retried unless `RETRY_ON_RATE_LIMIT` is on. A configured `FALLBACK_BASE_URL` is still tried after a 4xx other than 400, 401 or 403. The same retry rules apply to the calls to `FALLBACK_BASE_URL`: it is called again after a 5xx of its own, but not after its own timeout. |
| `RETRY_ON_RATE_LIMIT` | `False` | Off, a provider 429 or 529 goes straight back to the client with the provider's retry headers, and the client's own backoff decides when to try again. A configured `FALLBACK_BASE_URL` is still tried, as before. On, the proxy retries the same provider up to `MAX_RETRIES` times, as in 1.8.0, and each wait is at least the provider's `retry-after-ms` or `retry-after`. A `retry-after` over 60 seconds ends the retries and the client gets the reply. |
| `FALLBACK_BASE_URL` | `None` | Secondary provider URL for automatic failover. The request is not converted for it, so it must take the same API format as the first provider. With `AIR_GAPPED_MODE` on it is used only when it has the scheme, host and port of `EGRESS_GATEWAY_URL`. |
| `ENABLE_RETRY_FAILOVER` | `True` | On, a provider call is retried up to `MAX_RETRIES` times and may fail over to `FALLBACK_BASE_URL`. Off, there is no retry and no failover. |

**What the proxy remembers of a chat.** So that earlier messages go out the same way on every turn, the proxy
keeps hashes of them for `NEXT_TURN_VALUES_SECONDS` after their last use: in Redis when `REDIS_URL` is set,
under keys that start with `vault:turns:v1:`, else in memory (at most 32 MiB). For a signed thinking block it
also keeps where its text differs for your client, with the stand-ins that stood there. No text and no real
value is kept. With `SHIELD_ENCRYPTION_KEY` set, the hashes are made with it. Several processes need Redis
for this.

### Time and size limits
These settings bound how long a request can wait and how much the proxy reads. When one is
reached, the client gets an error in the API shape it called: an OpenAI error body, or on
`/v1/messages` an Anthropic one (`"type": "error"`). A stream that fails after it started
ends with one error event (`data: {"error": ...}` then `data: [DONE]`, or `event: error` on
`/v1/messages`). Restored text received before the failure is sent first. Nothing is sent
after the error event.

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `HTTP_TIMEOUT_SECONDS` | `120` | Time limit for the provider. One attempt at a non-streamed reply takes at most this long, from sending to the last byte of the reply (see `UPSTREAM_ATTEMPT_TIMEOUT_SECONDS`). A stream gets this long for its response headers, then this long between two pieces. Past it the client gets `HTTP 503` with `The upstream provider did not answer within HTTP_TIMEOUT_SECONDS`, or on a stream an error event with code `upstream_timeout`. A call that timed out is not sent to the same provider again. If nothing has reached the client yet, a configured `FALLBACK_BASE_URL` is tried next, with the full time too. A stream that has already started ends with the error event, without a fallback. Many SDKs retry a 503 on their own (the OpenAI and Anthropic SDKs twice by default), so set their retry count as well when each call is expensive. **Raise it for reasoning models** and other long answers without streaming: a call that needs more than two minutes fails with the default. For example `HTTP_TIMEOUT_SECONDS=900` allows 15 minutes; give your client and any load balancer in between at least as long. Raise it also for slow downloads of large files through the proxy. |
| `UPSTREAM_ATTEMPT_TIMEOUT_SECONDS` | unset | Total time for one attempt at a non-streamed reply, and for a stream's response headers. Unset, it is `HTTP_TIMEOUT_SECONDS`. `0` removes the total limit, as 1.8.0 did: only `HTTP_TIMEOUT_SECONDS` between two pieces of the reply applies. Gemini `streamGenerateContent` and Bedrock `converse-stream` and `invoke-with-response-stream` calls carry no `"stream"` field, so the proxy reads their whole stream as one reply and this limit covers all of it: set it above your longest such stream, or to `0`. Replies of MCP servers on `/v1/mcp` have the same limit (and 30 seconds between two pieces). |
| `HTTP_CONNECT_TIMEOUT_SECONDS` | `10` | Time limit for opening a connection to the provider. When the client disconnects during the TLS handshake with the provider, the proxy lets the handshake end (at most this long) and then closes the connection before it sends the request. |
| `MAX_UPSTREAM_RESPONSE_BYTES` | `268435456` | Largest successful non-streamed reply the proxy reads, in bytes (256 MiB). A larger reply is refused with `HTTP 502`, code `upstream_reply_too_large`, and the connection to the provider is closed. The default is above the largest reply a documented provider limit allows today (2,048 embeddings of 3,072 numbers, about 180 MiB as JSON). `0` reads replies of any size. Applies to MCP server replies on `/v1/mcp` and to Gemini and Bedrock streams, which the proxy reads as one reply (see `UPSTREAM_ATTEMPT_TIMEOUT_SECONDS`). Other streams are not affected. Provider error bodies are always cut at 64 KiB. It also limits the one JSON body some providers send as the answer to a stream request. |
| `REQUEST_BODY_TIMEOUT_SECONDS` | `120` | Longest a client may take to send its whole request body. Past it the request is refused with `HTTP 408` and nothing is forwarded. Each piece of the body must also arrive within 5 seconds. Applies to the provider routes, `/v1/guard/*`, `/v1/mcp` and `/v1/k8s/mutate`. A 10 MB body at 1 Mbit/s takes about 84 seconds. `0` removes the total limit. |
| `DRAIN_TIMEOUT_SECONDS` | `25` | Longest the `llm-shield-proxy` command waits for open requests and streams after `SIGTERM`. Two seconds before it ends, open streams get an error event (code `proxy_shutting_down`) and requests still waiting for the provider (or for a stream's first bytes, or for an MCP server) get `HTTP 503` (a JSON-RPC error on `/v1/mcp`); then the process exits. `0` waits without a limit. Keep Kubernetes `terminationGracePeriodSeconds` above it. |
| `STREAM_MAX_DURATION_SECONDS` | `3600` | Longest a streamed reply may run. Past it the client gets an error event with code `stream_deadline` and the stream ends. `0` removes the limit. |

### Advanced Integrations
| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `POLICIES_FILE_PATH` | `policies.yaml` | Path to the YAML file containing RBAC roles and tool policies. A file that cannot be used stops the start. So does a path other than the default with no file there, or an empty one. With no file at the default path, per-key policy is off. See [start-up checks](policies.md#start-up-checks). |
| `ENABLE_EXT_PROC` | `True` | Enable the Envoy gRPC External Processing listener. Set it to `true` explicitly when Envoy uses the listener (in the environment, a `.env` file or `config.yaml`): then a listener that cannot start, or missing gRPC libraries, is a startup error. Left at the default, the proxy serves HTTP without the listener, says so in the `Envoy listener:` line of the start-up summary, and reports `ext_proc` as `not_installed` or `not_started` on `/healthz`, `/readyz` and the `llm_shield_ext_proc_listener` metric. Missing libraries are also a startup error when `EXT_PROC_SOCK_PATH` is set. There is a warning too when the listener has its libraries and could not start. When the libraries are missing, there is one only if the default socket directory `/var/run/llm-shield` already exists: it names the directory, and the proxy starts; up to 1.8.0 that directory alone stopped the start. The container image includes the libraries; from PyPI install `llm-shield-proxy[ext-proc]`. Keep Envoy's `failure_mode_allow: false`. The listener does not need `SHIELD_ENCRYPTION_KEY`. |
| `EXT_PROC_SOCK_PATH` | `/var/run/llm-shield/ext_proc.sock`| Unix Domain Socket path for Envoy `ext_proc`. Envoy needs the same path and must run in group 10001, see [the Envoy listener](features/secure-infrastructure-service-mesh/service-mesh-native-grpc-ext-proc-integration.md#setting-it-up-safely). The proxy sets the mode of the socket's folder, so it must own that folder or be able to make it; otherwise the listener cannot start. The Helm chart uses `/var/run/llm-shield/envoy/ext_proc.sock`. |
| `TELEMETRY_ENABLED` | `False` | The one switch for everything the proxy sends to `TELEMETRY_ENDPOINT_URL`. Off by default: nothing is sent, even when the URL is set (the proxy logs one INFO line at start in that case). When `true` and the URL is set, the proxy exports OpenTelemetry (OTLP) trace spans there, and after each successful non-streamed JSON reply it POSTs a usage count (see `ANONYMOUS_USAGE_TRACKING`). The trace export is set up at start, so a reload of this setting changes the usage counts but not the traces. Since 1.12.0. Before, the usage count was sent whenever the URL was set and `ANONYMOUS_USAGE_TRACKING` was at its default, even with this setting `false`. |
| `TELEMETRY_ENDPOINT_URL` | unset | Where telemetry goes. Used only when `TELEMETRY_ENABLED` is `true`. The OTLP/HTTP trace export (protobuf) and the JSON usage count both go to this one URL, so the endpoint must accept both, or set `ANONYMOUS_USAGE_TRACKING=false`. |
| `TELEMETRY_API_KEY` | unset | Sent as the `Authorization` header of the trace export. |
| `ANONYMOUS_USAGE_TRACKING` | `True` | With `TELEMETRY_ENABLED=true`, POST one JSON object to `TELEMETRY_ENDPOINT_URL` after each successful non-streamed JSON reply: `timestamp`, `project_id` (always `llm-shield-proxy`), `request_count` (always 1), `token_count` (the provider's `total_tokens`, 0 when the reply has none, `null` when it is not a whole number from 0 to 100,000,000) and `model` (the model name the provider returned, cut to 128 characters; `other` when it is not written like a model id, `unknown` when there is none). It holds no request or reply text and no key. Set `false` to keep traces and stop these counts. |
| `ENABLE_VAULT_SECRETS` | `False` | Enable HashiCorp Vault integration for dynamic secrets. |
| `VAULT_ADDR` | `None` | Address of the Vault server. Required when `ENABLE_VAULT_SECRETS` is on. |
| `VAULT_AUTH_METHOD` | `TOKEN` | How the proxy signs in to Vault: `TOKEN`, `KUBERNETES` or `APPROLE`, in capital letters. |
| `VAULT_TOKEN` | `None` | The Vault token. Required when `VAULT_AUTH_METHOD` is `TOKEN`. |
| `VAULT_ROLE_ID` | `None` | AppRole role id. Required when `VAULT_AUTH_METHOD` is `APPROLE`. |
| `VAULT_SECRET_ID` | `None` | AppRole secret id. Required when `VAULT_AUTH_METHOD` is `APPROLE`. |
| `VAULT_K8S_ROLE` | `None` | Vault role used when `VAULT_AUTH_METHOD` is `KUBERNETES`. Required then. |
| `VAULT_SECRET_PATH` | `None` | Path of the key-value secret to read, for example `secret/data/llm-shield/keys`. Without it nothing is fetched. |
| `VAULT_REFRESH_INTERVAL_SECONDS` | `300` | Seconds between two reads of the secret. A read that fails keeps the secrets already loaded. |
| `ENABLE_K8S_WEBHOOK` | `False` | Serve the Kubernetes mutating admission webhook at `/v1/k8s/mutate`. |

### Guard API
| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `GUARD_MAX_TEXTS_PER_REQUEST` | `4096` | Most texts one `/v1/guard/redact` or `/v1/guard/rehydrate` call may carry. A larger batch gets `HTTP 413`; the message and one WARNING log line name this setting and its value. 1.8.0 used `256`. |
| `GUARD_MAX_TOTAL_TEXT_CHARS` | `8000000` | Most characters one guard call may carry, counted across all its texts. A larger batch gets `HTTP 413`; the message and one WARNING log line name this setting and its value. 1.8.0 used `1000000`. |
| `GUARD_MAX_CONCURRENT_BATCHES` | `2` | Most large `/v1/guard/redact` and `/v1/guard/rehydrate` batches one process works on at the same time. The others wait their turn; none is refused for waiting. The work shares one Python interpreter lock with the server, so many large batches at once stall every other request and let uploads still in progress time out with `408`. A `/v1/guard/rehydrate/stream` step counts the same way, by its carry plus its text. Batches and stream steps of at most `GUARD_SMALL_BATCH_MAX_CHARS` characters are not counted. `0` means no bound, as in 1.8.0. |
| `GUARD_SMALL_BATCH_MAX_CHARS` | `1000000` | A redact or rehydrate batch of at most this many characters in total, or a stream step whose carry and text together are at most this many, never waits for a `GUARD_MAX_CONCURRENT_BATCHES` slot, so ordinary calls and streamed chunks are not held behind queued large ones. The default is the 1.8.0 size limit, so every batch 1.8.0 accepted runs at once as it did then. `0` makes every batch and stream step wait its turn. |

`PAYLOAD_MAX_SCAN_CHARS` applies to a guard call as well, so the lower of it and
`GUARD_MAX_TOTAL_TEXT_CHARS` decides; the guard's own limit is checked first.

Both are per-call limits against oversized batches. The defaults fit a long agent session
that a gateway sends as one call. Raise them only as far as your largest real request needs:
every key that can call the guard API gets the new bound, and scan time grows with the
characters sent. To keep the 1.8.0 limits, set `GUARD_MAX_TEXTS_PER_REQUEST=256` and
`GUARD_MAX_TOTAL_TEXT_CHARS=1000000`.
Neither value has an upper limit. The request body is still capped by
`MAX_PAYLOAD_SIZE_BYTES` (10 MiB by default), so a character bound above that cap has no
effect unless the cap is raised too. Both are read at startup, so a change needs a restart.
An environment value of zero or less stops the proxy from starting. They cannot be set per
role.

## Staying up to date

- **Container:** each proxy release publishes the exact version tag `vX.Y.Z` (for example
  `v1.7.2`) and `latest` to `ghcr.io/ninadphalak/llm-shield-proxy`. Releases after `v1.7.2`
  also publish a minor-line tag and a major-line tag (`1.7` and `1` style) that follow the
  newest release on that line. Pin `vX.Y.Z` where the image must not change under you.
  From 1.9.0 the image is published for `linux/amd64` and `linux/arm64` under the same tags,
  and Docker picks the matching one. Earlier releases are `linux/amd64` only.
- **pip:** `pip install --upgrade llm-shield-proxy`.
- **Pull before you run.** `docker run` does not update an image that is already on the
  machine, even for `latest`. Run `docker pull ghcr.io/ninadphalak/llm-shield-proxy:latest`, or
  add `--pull always` to `docker run`, then restart the container. To see the version it runs:
  `docker exec <container> python -c "import importlib.metadata as m; print(m.version('llm-shield-proxy'))"`.
- **What changed:** each release from 1.8.0 on has a page under
  [Release notes](releases/index.md), with migration notes when it changes behaviour.
- **The proxy does not check for updates.** It makes no call to PyPI, GitHub or this site.
  To hear about a release, on GitHub choose **Watch**, then **Custom**, then **Releases**, or
  read the feed `https://github.com/ninadphalak/LLM-Shield-Proxy/releases.atom`. Both also
  carry the three companion packages. Proxy releases are the ones tagged `vX.Y.Z`. All the
  ways to hear about security fixes are on
  [Security announcements](security-announcements.md).
- **Pinned a version in a repository?** Renovate reads Dockerfiles, Compose files and
  `requirements.txt` with no extra settings. For Dependabot, add to `.github/dependabot.yml`:

```yaml
version: 2
updates:
  - package-ecosystem: "docker"   # or "docker-compose", or "pip" for llm-shield-proxy==X.Y.Z
    directory: "/"
    schedule:
      interval: "weekly"
```

## Bedrock with an AWS role

With `BEDROCK_AUTH=sigv4` the proxy signs each request to Amazon Bedrock with AWS Signature Version 4, using the AWS credentials it runs under. It finds them the way the AWS SDKs do: environment variables, a shared profile, the ECS task role, the EKS pod role (IAM roles for service accounts or EKS Pod Identity) or the EC2 instance role. No Bedrock API key is configured, so there is no long-lived key to approve or rotate.

```bash
UPSTREAM_BASE_URL=https://bedrock-runtime.us-east-1.amazonaws.com
BEDROCK_AUTH=sigv4
VALID_VIRTUAL_KEYS=vk-team-a
```

Clients call the proxy with their virtual key, on Bedrock's own paths: the OpenAI-compatible `/openai/v1/chat/completions`, whole or streamed, or the native `/model/<model-id>/converse` and `/model/<model-id>/invoke` routes.

The proxy does not support Bedrock's native streaming routes, `converse-stream` and `invoke-with-response-stream` (`converse_stream` and `invoke_model_with_response_stream` in boto3). An AWS SDK cannot read those replies after they pass the proxy. For a streamed reply, use `/openai/v1/chat/completions`.

- The request is signed after redaction, so the signature covers the body Bedrock receives. Each retry is signed again.
- The client's key is removed. No provider key is added.
- Only requests the proxy supplies the credential for are signed: a virtual key, or `OVERRIDE_CLIENT_AUTH`. A client that sends its own Bedrock API key (`ENABLE_OPEN_BYOK_PASSTHROUGH`) keeps it.
- Only `https` requests to the Bedrock runtime host in `UPSTREAM_BASE_URL` or `FALLBACK_BASE_URL` are signed. A host a client picks with `X-Upstream-Base-Url` or `X-Shield-Fallback-Url` is not.
- Interface VPC endpoints (`vpce-....bedrock-runtime.<region>.vpce.amazonaws.com`), FIPS endpoints and the China regions are recognised. With private DNS on, the regular host name already reaches the endpoint.
- When the proxy has no AWS credentials, the request is not sent and the client gets HTTP 503 with the reason. After a lookup finds none, the proxy waits 30 seconds before it looks again.
- Every request is signed with the proxy's one AWS identity. A role's own `upstream_api_key` in `policies.yaml` is not used for a signed host, so roles cannot be split across AWS accounts this way. Use one proxy per account.
- The proxy sends the model ID's `:` as `%3A` and keeps an encoded `/` encoded, as the AWS SDKs do. So an inference profile or provisioned throughput ARN works as a model ID when the client sends its `/` as `%2F` (the AWS SDKs do).
- The role needs permission to call the models it serves. The native routes above use `bedrock:InvokeModel`. A streamed reply can also need `bedrock:InvokeModelWithResponseStream`. Check Bedrock's IAM documentation for the routes you use.
- Signing needs `botocore`. The container image has it. With pip, install `llm-shield-proxy[aws]`. Without it, the proxy does not start with `BEDROCK_AUTH=sigv4`.
- The Envoy `ext_proc` listener does not sign: Envoy sends the request itself. Use Envoy's own AWS request signing filter there.

The deployment kits wire the role for you:

- **Helm** (`deploy/helm/llm-shield-proxy`): `aws.bedrockAuth=sigv4` sets `BEDROCK_AUTH`. For IAM roles for service accounts, `aws.roleArn` puts `eks.amazonaws.com/role-arn` on the chart's ServiceAccount. For EKS Pod Identity, associate the role with that ServiceAccount and set `aws.podIdentity=true`, so the chart's NetworkPolicy lets the pod reach the Pod Identity Agent. Point `UPSTREAM_BASE_URL` (in `extraEnv`) at the Bedrock host.
- **Terraform on ECS** (`deploy/terraform/aws-ecs`): `bedrock_auth = "sigv4"` sets `BEDROCK_AUTH` and gives the task role `bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream` on `bedrock_model_arns`, and nothing else. `examples/bedrock` is a complete setup.

## TLS/HTTPS Deployment

In production, run the proxy behind TLS. You can terminate TLS directly at the proxy using standard certificate files:

```bash
llm-shield-proxy --tls-cert-file /etc/ssl/certs/server.crt --tls-key-file /etc/ssl/private/server.key
```

Set both. HTTPS needs the certificate and the key. With only one of them the proxy does not start: it prints one line that names the missing one and exits with status 2.

### Docker Compose Example
```yaml
services:
  llm-shield:
    image: ghcr.io/ninadphalak/llm-shield-proxy:latest
    ports:
      - "8443:8000"
    environment:
      - UPSTREAM_BASE_URL=https://api.openai.com
      - VALID_VIRTUAL_KEYS=${SHIELD_CLIENT_KEYS}
      - OPENAI_API_KEY=${OPENAI_API_KEY}
      - TLS_CERT_FILE=/certs/server.crt
      - TLS_KEY_FILE=/certs/server.key
    volumes:
      - ./certs:/certs:ro
    healthcheck:
      test: ["CMD", "python", "-c", "import socket; socket.create_connection(('127.0.0.1', 8000), 3)"]
```

The health check of the image uses HTTP. Without the `healthcheck` above, a container that serves HTTPS is
marked unhealthy. The probes of the Helm chart use HTTP too, so with the chart end TLS at your Ingress or
Gateway, not in the pod.

## Kubernetes (Helm)

The chart in `deploy/helm/llm-shield-proxy` takes the keys from a Secret:

```bash
kubectl create secret generic llm-shield-keys \
  --from-literal=VALID_VIRTUAL_KEYS=<client key> \
  --from-literal=OPENAI_API_KEY=<provider key>

helm install llm-shield deploy/helm/llm-shield-proxy \
  --set "envFrom[0].secretRef.name=llm-shield-keys"
```

Any other setting goes in `extraEnv` as a `name`/`value` list. `webhook.enabled=true` also
serves the [mutating webhook](features/secure-infrastructure-service-mesh/zero-dependency-kubernetes-mutating-webhook.md);
set `webhook.sidecarSecretName` to the Secret each injected sidecar should load its keys
from. The chart runs as the image's non-root user, adds a PodDisruptionBudget, and requests
128Mi of memory with a 256Mi limit: the proxy holds about 75-100 MiB idle.

`service.httpPort` is the port the Service answers on (8000 by default). The proxy always listens
on 8000 inside the pod, and the health checks use that port, so do not set `PORT` in `extraEnv`.
The Service has no port for the Envoy listener, which is a
[Unix socket in the pod](features/secure-infrastructure-service-mesh/service-mesh-native-grpc-ext-proc-integration.md#with-the-helm-chart).
The listener is on by default. With `extProc.enabled=false` the chart leaves it out.

From a release on, the chart is also published to GHCR, signed, under the release version.
`helm install llm-shield oci://ghcr.io/ninadphalak/charts/llm-shield-proxy --version X.Y.Z`
installs it without a checkout; [Signed supply chain](features/secure-infrastructure-service-mesh/ci-cd-supply-chain-security.md)
shows how to check its signature and the image's first.

This is the only chart. The second one that lived in `charts/llm-shield-proxy` was removed in
1.6.8; its values map to this one as `env.UPSTREAM_API_KEY` and `config.VALID_VIRTUAL_KEYS`
to keys in the Secret above.

### Files and disks

The container's own file system is read-only. Mount every file the proxy reads, and every
folder it writes to, with `extraVolumes` and `extraVolumeMounts`. Both are lists written as in
a pod spec, and both are empty by default. A mount only makes the file visible: a setting has
to name its path.

This example gives the proxy a policies file and a disk for the audit log. It puts the file in a
ConfigMap, which is right only for a file with no secret in it: one that
[names each client key by its fingerprint](policies.md#in-kubernetes). A file that holds client keys, or a
secret such as a role's `upstream_api_key`, belongs in a Secret. For such a file, create the Secret instead
of the ConfigMap:

```bash
kubectl create secret generic llm-shield-policies --from-file=policies.yaml
```

and use this `policies` entry under `extraVolumes`. The rest of the example stays as it is.

```yaml
  - name: policies
    secret:
      secretName: llm-shield-policies
```

The commands for the ConfigMap and the disk (with a Secret, leave out the first one):

```bash
kubectl create configmap llm-shield-policies --from-file=policies.yaml

kubectl apply -f - <<'YAML'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: llm-shield-audit
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 10Gi
YAML
```

Then save this as `values-files.yaml`:

```yaml
extraVolumes:
  - name: policies
    configMap:
      name: llm-shield-policies
  - name: audit
    persistentVolumeClaim:
      claimName: llm-shield-audit

extraVolumeMounts:
  - name: policies
    mountPath: /etc/llm-shield
    readOnly: true
  - name: audit
    mountPath: /var/lib/llm-shield

extraEnv:
  - name: POLICIES_FILE_PATH
    value: /etc/llm-shield/policies.yaml
  - name: AUDIT_DURABILITY
    value: required
  - name: AUDIT_DURABLE_PATH
    value: /var/lib/llm-shield/audit-{instance_id}-{pid}.jsonl
```

and install:

```bash
helm install llm-shield deploy/helm/llm-shield-proxy \
  --set "envFrom[0].secretRef.name=llm-shield-keys" \
  -f values-files.yaml
```

To change the policy, update the ConfigMap or the Secret. The proxy applies the new file
[without a restart](policies.md#in-kubernetes):

```bash
kubectl create configmap llm-shield-policies --from-file=policies.yaml \
  --dry-run=client -o yaml | kubectl apply -f -
```

For a Secret, start that command with `kubectl create secret generic` and keep the rest.

About the audit disk:

- `{instance_id}` is the pod's name, so each new pod starts a file of its own. The proxy never
  deletes a file. Watch the free space: with `required`, a record that cannot be written fails
  the request.
- A `ReadWriteOnce` claim attaches to one node. With more than one replica, or when an update
  starts the new pod on another node, the second pod waits for the disk. Use a storage class that
  offers `ReadWriteMany` for more than one replica.
- The pod runs as user and group 10001. Kubernetes gives most disks to that group (`fsGroup`). For
  a network share that ignores it, make the folder writable for group 10001 yourself.

Which setting goes with which mount (names in capitals go in `extraEnv`):

| File or folder | Setting | Volume |
| :--- | :--- | :--- |
| Policies file | `POLICIES_FILE_PATH` | Secret if it holds client keys or other secrets, else ConfigMap; read-only |
| Audit log | `AUDIT_DURABILITY` and `AUDIT_DURABLE_PATH` | PersistentVolumeClaim, writable |
| Audit signing key | `AUDIT_SIGNING_KEY_FILE` | Secret, read-only |
| Private CA for the provider or for Vault | `CA_BUNDLE_FILE` | ConfigMap or Secret, read-only. For the provider the file replaces the public list of authorities, so it must hold every CA the provider needs. For Vault it is added to that list. |
| Client certificate and key | `mTLS.enabled=true` with `mTLS.clientCertPath` and `mTLS.clientKeyPath` in the values | Secret, read-only |
| Custom patterns | `CUSTOM_REGEX_PATH` | ConfigMap, read-only |
| [Profile file](#a-profile-of-your-own) | `config.profile` in the values | ConfigMap, read-only |
| Local name model, with `tokenizer.json` beside it | `ENABLE_TIER3_ONNX_NER=true` and `ONNX_MODEL_PATH` | A read-only volume that already holds both files. The stock image cannot run the model: build one with the `ner` extra, and raise the memory limit. |

Of these files, only the policies file is read again while the proxy runs. Restart the pods after you change any
other file in the table (`kubectl rollout restart deployment/<name>`).

Nothing else needs a writable path. The chart already mounts a 64Mi temporary folder at `/tmp`
and the Envoy socket folder at `/var/run/llm-shield`, and the proxy downloads no model, so it has
no cache folder. Do not mount over those two paths or over `/app`, which holds the program.

### More than one replica

Without `REDIS_URL` each process keeps its own session vaults, rate-limit buckets and
agent-loop counts. A load balancer does not keep a session on one pod, so with two or more
replicas:

- a restore that reaches another replica than its redaction leaves the stand-ins in the
  text. This happens to a `/v1/guard/rehydrate` call after `/v1/guard/redact` (LiteLLM's
  guardrail makes both), and to a reply that uses a stand-in an earlier turn got on another
  replica. `llm_shield_guard_restore_without_vault_total` counts the Guard API cases;
- without `SHIELD_ENCRYPTION_KEY`, the same value gets a different stand-in on each
  replica, since each process seeds its stand-ins from its own random key;
- each replica applies the rate limits and the agent-loop breaker on its own.

Give all replicas one Redis (or Valkey, or ElastiCache with cluster mode disabled) in
`REDIS_URL`. Set `EXPECTED_REPLICAS` to the most replicas that can run, so a replica that
starts without `REDIS_URL` says so in one warning; with `SHARED_STATE_CHECK=refuse` it stops
instead. The start-up summary's `Session store:` line says which store the process uses.

The chart sets `EXPECTED_REPLICAS` for you. For a URL with a password, keep it in a Secret:

```bash
kubectl create secret generic llm-shield-redis \
  --from-literal=REDIS_URL='rediss://:<token>@<host>:6379/0'

helm install llm-shield deploy/helm/llm-shield-proxy \
  --set "envFrom[0].secretRef.name=llm-shield-keys" \
  --set replicaCount=3 \
  --set config.redisUrlSecret.name=llm-shield-redis \
  --set config.sharedStateCheck=refuse
```

On AWS, `deploy/terraform/aws-elasticache` creates an ElastiCache group with TLS and an
AUTH token and puts `REDIS_URL` in Secrets Manager.
