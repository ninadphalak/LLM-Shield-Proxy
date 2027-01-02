---
title: Keeping data in the EU
description: Where personal data can go when you run LLM-Shield-Proxy, how to keep each place in the EU, and the EU addresses of OpenAI, Azure, Amazon Bedrock and Google Cloud.
---

# Keeping data in the EU

You run the proxy yourself, and nothing is sent to us. So where the data goes is decided by your own
settings and by the model provider you pick. This page lists each place and how to keep it in the EU.

It is not legal advice. It is about the place where data is stored and processed. It does not say which
country's law applies to a provider, or whether your use of a provider is allowed. Ask your
data-protection officer about both.

## The places data can go

| Place | What is there | How to keep it in the EU |
| --- | --- | --- |
| The proxy | The request with the real values, in memory | [Run it in an EU region](#1-run-the-proxy-and-redis-in-an-eu-region) |
| Redis, if you use it | The values the proxy replaced, until they expire | [An EU region, no snapshots, encrypted](#2-keep-redis-off-the-disk-and-encrypted) |
| The model provider | The request after replacement. A value the proxy [does not find](/docs/limitations) is in it as written | [One EU address](#3-send-requests-to-one-eu-address) |
| A name service, if you use one | Text before replacement | [Use the local model, or a service in your own network](#4-keep-name-detection-in-your-network) |
| Telemetry | Counts, times and trace spans | [Leave it off, or use your own collector](#5-leave-telemetry-off) |
| Logs and audit records | Times, sessions, paths and how many values were replaced. Audit records hold no text of the request | [Keep your log system in the EU](#6-keep-logs-in-the-eu) |
| Other services you connect | MCP tool servers (`UPSTREAM_MCP_BASE_URL`), HashiCorp Vault (`VAULT_ADDR`), a policy server (`OPA_URL`) | None is set by default. Use ones in the EU |

We ran the proxy with a stand-in provider, Redis and the local name model, and with telemetry off, and
recorded every network connection it opened. There were connections to Redis and to the provider, and no
others. That was one run on Linux with one request. Limit outgoing traffic in your firewall as well, so
that a wrong setting cannot send data somewhere else.

## 1. Run the proxy and Redis in an EU region

Pick an EU region at your cloud provider for the proxy, for Redis and for the disks and backups of both.
The [deployment guide](/docs/deployment) has Docker, Helm and Terraform. The Terraform modules
use the region of your AWS provider block, for example `eu-central-1` (Frankfurt).

Not every European region is in the EU. London and Zurich are not.

A load balancer or CDN that ends TLS in front of the proxy sees the real values too. Keep it in the EU as well.

## 2. Keep Redis off the disk and encrypted

One proxy process needs no Redis. It keeps the values in its memory. More than one process
needs [Redis](/docs/features/data-protection-pii-redaction/stateless-redis-ttl-vault).

**No snapshots.** By default Redis writes its data to disk from time to time. A snapshot or a backup can hold values
after they have expired in Redis. To turn that off in your own Redis:

```yaml
services:
  redis:
    image: redis:7
    command: ["redis-server", "--save", "", "--appendonly", "no"]
```

Check it with `redis-cli config get save`, which must show an empty value, and
`redis-cli config get appendonly`, which must show `no`. After a restart of this Redis the stored values
are gone, and the proxy cannot put them back into the replies of open sessions.

In a managed Redis, turn off automatic backups and do not add a replica in another region. The Terraform module
`deploy/terraform/aws-elasticache` has snapshots off by default, and encrypts the disk and the connection.

**Encrypted connection.** Use a `rediss://` address in `REDIS_URL`, with a password.

**Encrypted values.** From 1.18.0 the proxy can encrypt the values before it stores them, with a key that you make.
Then someone who can read Redis, or a backup of it, does not see the values. Set
`STORED_VALUES_ENCRYPTION_KEYS`. It is off by default. The
[page on the store](/docs/features/data-protection-pii-redaction/stateless-redis-ttl-vault) has the steps.

## 3. Send requests to one EU address

Set `UPSTREAM_BASE_URL` to an EU address. Then every request goes there, whatever path the client calls.
Without it, requests go to `api.openai.com`, `api.anthropic.com` or `generativelanguage.googleapis.com`,
and none of these three is an EU address.

```bash
UPSTREAM_BASE_URL=https://eu.api.openai.com
UPSTREAM_API_KEY=...
VALID_VIRTUAL_KEYS=...
```

Put the key in `UPSTREAM_API_KEY`. The proxy sends `OPENAI_API_KEY` to `api.openai.com` only. If it is the only
key you set, a request to the EU address is refused and nothing is sent.

Three settings can send a request to another address:

- `FALLBACK_BASE_URL` is where a request goes when the first provider fails. Leave it empty, or give an EU address.
- `EXTRA_PROVIDERS` adds more providers under their own names. Give EU addresses only.
- `ALLOW_CLIENT_UPSTREAM_OVERRIDE` lets a client pick the address. It is off by default. Leave it off.

### European providers

[Hosted in Europe](/docs/guides/routers-and-aggregators#hosted-in-europe) lists providers whose own pages say
that they run in Europe, with the address to use. Mistral, OVHcloud and Scaleway are among them.

### EU addresses of the large providers

This is what each provider's own page said on 2026-12-30. Read the page again before you rely on it.

| Provider | `UPSTREAM_BASE_URL` | What its page says | Tested with the provider |
| --- | --- | --- | --- |
| OpenAI | `https://eu.api.openai.com` | [Data residency](https://developers.openai.com/api/docs/guides/data-residency): storage and processing in the EEA and Switzerland for the endpoints and models it lists, for a project made with that region. You ask OpenAI's sales team for it first | not tested |
| Azure OpenAI | `https://<resource>.openai.azure.com` | [Deployment types](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/deployment-types): a Data Zone deployment stays in the EU data zone, which can include Norway and Switzerland. A Standard deployment stays in the geography of the resource | not tested |
| Amazon Bedrock | `https://bedrock-runtime.eu-central-1.amazonaws.com` | [Cross-Region inference](https://docs.aws.amazon.com/bedrock/latest/userguide/geographic-cross-region-inference.html): a request to an `eu.` inference profile stays in the EU geography, and can be processed in another region there | not tested |
| Google Cloud, EU | `https://aiplatform.eu.rep.googleapis.com` | [Locations](https://docs.cloud.google.com/gemini-enterprise-agent-platform/resources/locations): the EU multi-region processes in EU member states | not tested |
| Google Cloud, one region | `https://europe-west1-aiplatform.googleapis.com` | [Data residency](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/learn/data-residency): processing in the country of the region depends on the model | not tested |

"Not tested" means that no request was sent to this provider through the proxy. Our tests use a stand-in for the provider. They check
that the proxy calls this address, puts the key in the right header (`api-key` for Azure, `Authorization` for the others) and
replaces an email address in the text.

What to know about each one:

- **OpenAI:** the region belongs to the project and cannot be changed later. Use a key of that project. Its page has
  a table of what is stored and what is processed in the region. The two are not the same for every endpoint: files are stored
  there, with no processing in the region. What the page calls system data can be stored and processed elsewhere.
- **Azure OpenAI:** an EU resource is not enough. A deployment whose type starts with `Global` can process a request in any Azure
  region. Pick `DataZoneStandard`, or `Standard` in an EU region.
- **Amazon Bedrock:** use a model id that starts with `eu.`, not `global.`. AWS says not to go by the prefix alone:
  [`GetInferenceProfile`](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-support.html) shows the regions a
  profile can use from yours. A streamed reply needs the OpenAI-compatible path. See
  [Bedrock with an AWS role](/docs/deployment#bedrock-with-an-aws-role).
- **Google Cloud:** the location is also in the path of the request, as `locations/eu` or `locations/europe-west1`. The `global`
  location gives no guarantee about the place. Google Cloud takes an access token that expires, and the
  proxy does not renew it. So let each caller send its own token: set `ENABLE_OPEN_BYOK_PASSTHROUGH=true` and
  `BYOK_KEY_PREFIXES=ya29.`. The proxy then checks only how the token starts, so let only your own applications reach it.

### Providers with no EU address of their own

- **Anthropic's own API:** [its page](https://platform.claude.com/docs/en/manage-claude/data-residency) names two places for
  processing, the US and "global", and one for storage, the US. For Claude in the EU, look at Amazon Bedrock
  and Google Cloud, and check the model you want in their tables.
- **The Gemini API with an API key** (`generativelanguage.googleapis.com`): [its terms](https://ai.google.dev/gemini-api/terms) say
  that data can be stored for a short time in any country where Google has facilities. Use Google Cloud instead.
- **Coding agents:** `llm-shield-proxy agent claude`, `agent codex` and `agent gemini` call the provider's usual address. To
  use another one, give it with `--upstream`.

## 4. Keep name detection in your network

Names are not detected by default. Both ways to turn detection on can stay in your network:

- **The local model** runs inside the proxy and sends the text nowhere. You download it once. See
  [names with the local model](/docs/features/data-protection-pii-redaction/tier-3-quantized-onnx-bert-ner).
- **A name service of your own** gets the text before anything is replaced. The proxy refuses an address outside your private network
  unless `NER_PLUGIN_ALLOW_PUBLIC_HOST=true`. Leave that off. See
  [your own name service](/docs/features/data-protection-pii-redaction/bring-your-own-name-model).

## 5. Leave telemetry off

`TELEMETRY_ENABLED` is off by default, and nothing is sent. If you want traces, set `TELEMETRY_ENDPOINT_URL` to a collector
in the EU. The proxy has no address of ours built in for it.

## 6. Keep logs in the EU

The proxy writes its logs and audit records to its own output, and with `AUDIT_DURABLE_PATH` to a file. Where they go from there is up to
you. Pick an EU region for your log system. Audit records hold no text of the request. The
session names that your application picks can be in them. Do not put a person's name in `X-Session-ID`, or set
`AUDIT_SESSION_ID=digest` to hide every session name.
See [what the audit log records](/docs/compliance/security-review#what-does-the-audit-log-record).

## Check your deployment

1. Start the proxy and read the start-up summary. `Forwarding to:` must show your EU address. The line `Providers by route:` must not
   be there: it means that `UPSTREAM_BASE_URL` is not set.
2. Send one request with a made-up name and email address.
3. In your firewall's log, check that the proxy connected to your Redis and to the EU address, and to nothing else.

Tests: [`tests/test_eu_provider_addresses.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_eu_provider_addresses.py)
