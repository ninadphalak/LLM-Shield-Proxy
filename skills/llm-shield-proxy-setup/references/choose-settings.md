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

To add or remove a client key, the person changes the list. The proxy reads its environment only at the
start, so restart it, or start the container again with the new list. Keys in a settings file in the proxy's own
folder [are read again without a restart](https://llmshieldproxy.com/docs/deployment#changing-the-files-while-the-proxy-runs).

## Provider

| Provider | `UPSTREAM_BASE_URL` | Key setting |
| :--- | :--- | :--- |
| OpenAI | leave unset | `OPENAI_API_KEY` |
| Anthropic | leave unset | `ANTHROPIC_API_KEY` |
| Gemini API, called with Google's own SDK | leave unset | `GEMINI_API_KEY` |
| Gemini API, called with an OpenAI SDK | `https://generativelanguage.googleapis.com/v1beta/openai` | `GEMINI_API_KEY` |
| Azure OpenAI | `https://<resource>.openai.azure.com` | `UPSTREAM_API_KEY` |
| Amazon Bedrock with a Bedrock API key | `https://bedrock-runtime.<region>.amazonaws.com` | `UPSTREAM_API_KEY` |
| DeepSeek | `https://api.deepseek.com` | `DEEPSEEK_API_KEY` |
| Groq | `https://api.groq.com/openai/v1` | `UPSTREAM_API_KEY` |
| OpenRouter | `https://openrouter.ai/api/v1` | `UPSTREAM_API_KEY` |
| Together | `https://api.together.xyz/v1` | `UPSTREAM_API_KEY` |
| Another OpenAI-compatible API, such as a company gateway | its base URL | `UPSTREAM_API_KEY` |
| Another API in Anthropic's format, such as a company gateway | its base URL, without `/v1` | `UPSTREAM_API_KEY` |
| A model server of your own, such as Ollama, vLLM or LM Studio | its base URL, without `/v1` | none for a local address that asks for no key, otherwise `UPSTREAM_API_KEY` |
| Any of these next to another provider, with a name: clients use `/<name>/v1` | leave unset. Add the address to `EXTRA_PROVIDERS` as `name=address KEY_VARIABLE` | a variable of its own, or none |

One proxy serves OpenAI, Anthropic and Gemini with no address: give it each provider's key, and the path a
client calls decides the provider (1.16.0 or later). With only an OpenAI key, a request for
Claude or Gemini gets HTTP 400 that names the key to set.
An `UPSTREAM_BASE_URL`, even the default one, turns the choice by path off: remove it from the set-up. Up to
1.15.0, set it for Anthropic (`https://api.anthropic.com`) and for Gemini
(`https://generativelanguage.googleapis.com`), one proxy for each provider. A local model server that asks for
no key also needs `UPSTREAM_API_KEY=unused` there.

With a model server on the person's machine and the proxy in Docker, `localhost` does not reach it: see
[a model server of your own](https://llmshieldproxy.com/docs/proxy#a-model-server-of-your-own-ollama-vllm-lm-studio).
If the machine reaches the provider only through a company HTTP proxy, see
[the proxy settings for that](https://llmshieldproxy.com/docs/deployment#core-proxy-settings).

A provider other than OpenAI, Anthropic and Gemini is not chosen by path. Next to another provider it needs a
name in `EXTRA_PROVIDERS`, 1.16.0 or later
([how](https://llmshieldproxy.com/docs/deployment#a-local-model-or-another-provider-next-to-the-cloud-ones)):
`EXTRA_PROVIDERS="ollama=http://localhost:11434,openrouter=https://openrouter.ai/api/v1 OPENROUTER_API_KEY"`.
The second word is the name of the variable that holds the key, never the key. That variable cannot be one of
the proxy's own settings, such as `DEEPSEEK_API_KEY`. Or, if the project uses LiteLLM, use its guardrail
([wire-clients.md](wire-clients.md#litellm)).

For a router or aggregator that the table does not name, its address and how it was checked are in
[routers and aggregators](https://llmshieldproxy.com/docs/guides/routers-and-aggregators).

For Amazon Bedrock with an AWS role, read
[Bedrock with an AWS role](https://llmshieldproxy.com/docs/deployment#bedrock-with-an-aws-role).

## From a need to a setting

| Need | Setting | Default | When to leave it alone |
| :--- | :--- | :--- | :--- |
| Only this machine calls the proxy | `HOST` set to `127.0.0.1` | `0.0.0.0` | In a container. There, limit the published port instead. A sidecar does set it: see [run-sidecar.md](run-sidecar.md). |
| Another port | `PORT` | `8000` | With the Helm chart. It expects 8000 in the pod. |
| Personal data the model writes itself is removed, and some files that are not scanned are refused | `SHIELD_PROFILE` set to `strict` (1.16.0 or later; for an older version see the note) | `balanced` | The application needs every reply exactly as the model wrote it, or needs those files. |
| The system prompt holds the company's own contact details | `REDACTION_ALLOW_VALUES` set to those values, separated by commas | empty | The values belong to other people. The provider sees each value listed here. |
| Conversations survive a restart, or more than one copy or worker runs | `REDIS_URL` | not set | One copy, and a restart may end open conversations. |
| The same value gets the same stand-in in each copy and after a restart | `SHIELD_ENCRYPTION_KEY` | not set | One copy with no long conversations. |
| More than one copy runs | `EXPECTED_REPLICAS` set to the number of copies | `1` | With the Helm chart. It sets this itself. |
| A copy without Redis must not start | `SHARED_STATE_CHECK` set to `refuse` | `warn` | One copy runs. |
| Read PDF and Word files in requests | `DOCUMENT_SCAN` set to `redact` or `block` | `off` | The project sends no such files. |
| Long conversations of a coding agent | `SCAN_CACHE_ENABLED` set to `true`, and an `X-Session-ID` header from the client | `false` | Short requests. |
| Names of people | `NER_PLUGIN_URL`, a name service the person runs: see [names.md](names.md) | not set | The person accepts that names reach the provider. |
| Their own ids, project names or client names | `CUSTOM_REGEX_PATH`, a file the person writes: see [tune-detection.md](tune-detection.md#their-own-ids-project-names-and-client-names) | not set | The text holds none. |
| Replies for people to read, such as chat, summaries and e-mail | `SHIELD_DEFAULT_MASKING_MODE` set to `STRUCTURAL_TAG` | `SYNTHETIC` | An agent's tool calls must carry the values. |
| The provider's certificate comes from the company's own authority | `CA_BUNDLE_FILE`, the path of a PEM file: see [https.md](https.md#a-provider-or-gateway-with-a-private-certificate) | not set | The provider has a public certificate. For the provider the file replaces the public list, so it must hold every authority the proxy needs. |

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
- Names: [names.md](names.md) has the steps. The service sees the text before it is redacted, so it must run in the
  person's own network.

## Customer or patient data

- **Names of people are sent as written with the default settings.** Ask whether to turn on names, with
  [names.md](names.md), and say what it costs: in most cases one more service to run, and more time for each request.
- **Some other details are not found either,** such as a city or a ZIP code on its own and most dates. Read the
  [limitations page](https://llmshieldproxy.com/docs/limitations) and name the ones that matter for this text.
- **Files.** PDF and Word files are sent unread until `DOCUMENT_SCAN` is on. Text inside pictures is not read.
- **Their own ids,** such as a customer or case number, need a pattern:
  [tune-detection.md](tune-detection.md#their-own-ids-project-names-and-client-names).
- **The proxy does not make anybody HIPAA or GDPR compliant.** It can support a program that the person runs. Say so
  under "Not covered" in the plan.

For health data follow [Using it with patient data](https://llmshieldproxy.com/docs/compliance/patient-data). More:
[HIPAA](https://llmshieldproxy.com/docs/compliance/hipaa) and [GDPR](https://llmshieldproxy.com/docs/compliance/gdpr).

## Different rules for each team or application

Each team or application gets a client key of its own, and a policies file gives that key a role. A role can
hold settings such as these:

```yaml
roles:
  support_app:
    SHIELD_DEFAULT_MASKING_MODE: STRUCTURAL_TAG
  build_agent:
    REDACTION_DISABLED_TYPES: [PHONE]
virtual_keys:
  "<client key of the support app>": "support_app"
  "<client key of the build agent>": "build_agent"
```

- The file holds client keys. You write the roles, the person puts the keys in, and git ignores the file. To
  keep the keys out of it, name each key by its id instead, the `virtual_key_id` in its audit records.
- Each key must also be in `VALID_VIRTUAL_KEYS`. A key with no role gets HTTP 403, unless the file sets a
  `default_role`.
- `POLICIES_FILE_PATH` is the path of the file. The default is `policies.yaml` in the folder where the proxy starts.
  In a container, mount the file read-only and set the path, as with the
  [patterns file](tune-detection.md#their-own-ids-project-names-and-client-names).
- In Kubernetes put it in a Secret, not in a ConfigMap, because it holds client keys. The person creates it with
  `kubectl -n <namespace> create secret generic llm-shield-policies --from-file=policies.yaml`. In `extraVolumes`
  use `secret` with `secretName: llm-shield-policies` in place of `configMap`.
- The person checks the file before the start with `llm-shield-proxy check-policies policies.yaml` (1.14.0 or
  later). It shows no key.
- A role that turns a type off sends that type to the provider. Ask first.

The [policies page](https://llmshieldproxy.com/docs/policies) has every name a role can hold.

## Leave these as they are

| Setting | Default | Why |
| :--- | :--- | :--- |
| `SHIELD_FAILURE_MODE` | `FAIL_CLOSED` | A request the proxy cannot scan is refused. With `FAIL_OPEN`, personal data can reach the provider when a scan fails. Change it only if the person asks and understands this. |
| `TELEMETRY_ENABLED` | `false` | Nothing is sent to a telemetry endpoint. |
| `OVERRIDE_CLIENT_AUTH` | `false` | With `true`, any caller can spend the provider key. Some example files use it for a trial only. |

## Everything else

For an audit or a customer's security review, read [audit-ready.md](audit-ready.md).

For HTTPS read [https.md](https.md). For tools of an MCP server read [tool-rules.md](tool-rules.md).

Rate limits, audit log files, Vault, air-gapped networks and time limits
are in the [deployment guide](https://llmshieldproxy.com/docs/deployment) and on the
[policies page](https://llmshieldproxy.com/docs/policies). Bring them up only if the person asks.
