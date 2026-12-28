# Choose the settings

Set only what the person needs. Each setting left out keeps its default, and the defaults are the
safe choice. Settings are environment variables.

## The keys

| Setting | Value |
| :--- | :--- |
| `VALID_VIRTUAL_KEYS` | The keys clients send to the proxy, separated by commas. With none, every request gets HTTP 401. |
| The provider key | See the next table. The proxy holds it. The application no longer does. |

**LiteLLM is different.** With its guardrail, set only `VALID_VIRTUAL_KEYS`. LiteLLM calls the provider
itself, so it keeps the provider key. The proxy needs no provider key and no `UPSTREAM_BASE_URL`.

The person makes a client key with
`python -c "import secrets; print(secrets.token_urlsafe(32))"` and stores it where the project keeps
its other secrets.

## Provider

| Provider | `UPSTREAM_BASE_URL` | Key setting |
| :--- | :--- | :--- |
| OpenAI | leave unset (`https://api.openai.com`) | `OPENAI_API_KEY` |
| Anthropic | `https://api.anthropic.com` | `ANTHROPIC_API_KEY` |
| Gemini API | `https://generativelanguage.googleapis.com` | `GEMINI_API_KEY` |
| DeepSeek | `https://api.deepseek.com` | `DEEPSEEK_API_KEY` |
| Groq | `https://api.groq.com/openai/v1` | `UPSTREAM_API_KEY` |
| OpenRouter | `https://openrouter.ai/api/v1` | `UPSTREAM_API_KEY` |
| Together | `https://api.together.xyz/v1` | `UPSTREAM_API_KEY` |
| Another OpenAI-compatible API, such as a company gateway | its base URL | `UPSTREAM_API_KEY` |
| Another API in Anthropic's format, such as a company gateway | its base URL, without `/v1` | `UPSTREAM_API_KEY` |

One proxy has one `UPSTREAM_BASE_URL`. For two providers, run one copy of the proxy for each, on
different ports. Or, if the project uses LiteLLM, use its guardrail
([wire-clients.md](wire-clients.md#litellm)).

For Amazon Bedrock with an AWS role, read
[Bedrock with an AWS role](https://llmshieldproxy.com/docs/deployment#bedrock-with-an-aws-role).

## From a need to a setting

| Need | Setting | Default | When to leave it alone |
| :--- | :--- | :--- | :--- |
| Only this machine calls the proxy | `HOST` set to `127.0.0.1` | `0.0.0.0` | In a container. There, limit the published port instead. |
| Another port | `PORT` | `8000` | In Kubernetes. The chart expects 8000 in the pod. |
| Personal data the model writes itself is removed, and some files that are not scanned are refused | `SHIELD_PROFILE` set to `strict` (1.16.0 or later; for an older version see the note) | `balanced` | The application needs every reply exactly as the model wrote it, or needs those files. |
| The system prompt holds the company's own contact details | `REDACTION_ALLOW_VALUES` set to those values, separated by commas | empty | The values belong to other people. The provider sees each value listed here. |
| Conversations survive a restart, or more than one copy or worker runs | `REDIS_URL` | not set | One copy, and a restart may end open conversations. |
| The same value gets the same stand-in in each copy and after a restart | `SHIELD_ENCRYPTION_KEY` | not set | One copy with no long conversations. |
| More than one copy runs | `EXPECTED_REPLICAS` set to the number of copies | `1` | In Kubernetes. The chart sets it. |
| A copy without Redis must not start | `SHARED_STATE_CHECK` set to `refuse` | `warn` | One copy runs. |
| Read PDF and Word files in requests | `DOCUMENT_SCAN` set to `redact` or `block` | `off` | The project sends no such files. |
| Long conversations of a coding agent | `SCAN_CACHE_ENABLED` set to `true`, and an `X-Session-ID` header from the client | `false` | Short requests. |
| Names of people | `NER_PLUGIN_URL`, a name service the person runs | not set | The person accepts that names reach the provider. |

Notes:

- `SHIELD_PROFILE`: 1.16.0 or later only. An older version ignores it without a message. There, set
  `ENABLE_RESPONSE_PII_REDACTION` to `true` and `UNMAPPED_BLOB_POLICY` to `block` in place of `strict`. On
  1.16.0 or later, check that the start-up log has a `Profile:` line with the profile you chose. A setting the person sets wins over the profile. `strict` refuses ordinary
  pictures sent as Ollama `images` or as Bedrock Converse images. If the project sends those, also set
  `UNMAPPED_BLOB_POLICY` to `warn`. `strict` does not read PDF or Word files. Most of
  them, and most pictures, are still sent to the provider unread. To have PDF and Word files read, set
  `DOCUMENT_SCAN`. The
  [deployment guide](https://llmshieldproxy.com/docs/deployment#how-strict-profiles) has the table.
- A profile file: offer it only when the person asks for something the three profiles do not give **and** has
  more than one deployment to keep the same. For one deployment, set the extra setting itself. It needs 1.16.0
  or later, and the same check of the `Profile:` line. `SHIELD_PROFILE` is then the path of the file. The
  [deployment guide](https://llmshieldproxy.com/docs/deployment#a-profile-of-your-own) has the format, the
  settings it can hold and the Kubernetes example.
- `SHIELD_ENCRYPTION_KEY`: the person makes it with
  `python -c "import secrets; print(secrets.token_hex(32))"`. It is a secret. All copies need the same
  one.
- `DOCUMENT_SCAN`: the container image has the PDF reader. With pip, install
  `"llm-shield-proxy[documents]"`. The
  [document page](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/pdf-and-word-documents)
  says what `redact` and `block` do to a file.
- Names: the [name model page](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/bring-your-own-name-model)
  has the steps. The service sees the text before it is redacted, so it must run in the person's own
  network.

## Leave these as they are

| Setting | Default | Why |
| :--- | :--- | :--- |
| `SHIELD_FAILURE_MODE` | `FAIL_CLOSED` | A request the proxy cannot scan is refused. With `FAIL_OPEN`, personal data can reach the provider when a scan fails. Change it only if the person asks and understands this. |
| `TELEMETRY_ENABLED` | `false` | Nothing is sent to a telemetry endpoint. |
| `OVERRIDE_CLIENT_AUTH` | `false` | With `true`, any caller can spend the provider key. Some example files use it for a trial only. |

## Everything else

For an audit or a customer's security review, read [audit-ready.md](audit-ready.md).

Rate limits, audit log files, roles per client key, TLS, Vault, air-gapped networks and time limits
are in the [deployment guide](https://llmshieldproxy.com/docs/deployment) and on the
[policies page](https://llmshieldproxy.com/docs/policies). Bring them up only if the person asks.
