# Running behind LiteLLM

LiteLLM ships LLM Shield Proxy as a built-in guardrail, `guardrail: llm_shield_proxy`
([BerriAI/litellm#42645](https://github.com/BerriAI/litellm/pull/42645), merged
2026-10-05). LiteLLM keeps its own routing, retries and budgets, and calls the Shield to
redact each request and restore each reply. LiteLLM documents the guardrail on its own page:
[LLM Shield Proxy guardrail](https://docs.litellm.ai/docs/proxy/guardrails/llm_shield_proxy).

It needs LiteLLM 1.106.0 or later. An older LiteLLM starts anyway and sends every request to
the provider unredacted. [Step 4](#step-4-is-it-on) shows how to tell, and
[Older LiteLLM versions](#older-litellm-versions) has the wirings that work there.

## Turn it on

**Check which routes your clients call.** On LiteLLM releases up to the time of writing, the
built-in `llm_shield_proxy` guardrail covers these routes:

- `/v1/chat/completions`
- `/v1/completions`
- `/v1/responses`
- `/v1/messages`

It does not cover the Gemini-native `generateContent` and `streamGenerateContent` requests. Their
text reaches the provider as written, even with the guardrail on. For those, use one of the
covered routes. Or put LLM Shield Proxy in front of LiteLLM: set it as the client's base URL and
set `UPSTREAM_BASE_URL` to LiteLLM, as in the [LiteLLM recipe](../litellm-ollama-recipe.md).

On LiteLLM pass-through routes, such as `/gemini/...` and `/vertex_ai/...`, a reply is not
restored. A Gemini-format request sent there is not redacted either.

### Step 1: start the Shield

Use llm-shield-proxy 1.9.1 or later. Earlier versions send a value that comes right after a
JSON escape such as `\n` in tool-call arguments to the provider. With Docker:

```bash
docker pull ghcr.io/ninadphalak/llm-shield-proxy:latest
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-shield-demo \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

`docker run` does not update an image that is already on the machine, so run `docker pull`
first. To check the version of the running container:

```bash
docker exec shield python -c "import importlib.metadata as m; print(m.version('llm-shield-proxy'))"
```

With pip, pass `--host 127.0.0.1`, because the default is `0.0.0.0`:

```bash
pip install -U llm-shield-proxy
VALID_VIRTUAL_KEYS=sk-shield-demo llm-shield-proxy --host 127.0.0.1 --port 8000
```

In PowerShell, set `$env:VALID_VIRTUAL_KEYS = "sk-shield-demo"` on its own line first.

`VALID_VIRTUAL_KEYS` is the key LiteLLM will send. `sk-shield-demo` is a made-up value. It
is acceptable while the Shield listens on `127.0.0.1` only, as it does above. Replace it
before anything else can reach the port. The Shield needs no provider key on this route:
LiteLLM makes the model call. A Shield that serves only this route prints `Forwarding to:
https://api.openai.com` and `Provider key set: no` in its start-up summary. Both are expected
here. If the Shield's environment also holds `ANTHROPIC_API_KEY` or `GEMINI_API_KEY`, the summary
names the providers by route instead, and the guard calls work the same. Since 1.11.0 the second line reads `Provider key set: no (/v1/guard/* needs none)`, and
a missing `ext_proc` library is no warning, unless the folder `/var/run/llm-shield` exists. Older
versions always print a warning. That is expected too.

With pip the summary says `Envoy listener: off`, because a plain `pip install` leaves out the
listener's libraries. The container image has them, so there the summary says that the listener is
running. Both are expected.

Check the Shield and the key before LiteLLM is involved. This redacts one text, prints what
the model provider would see, then restores it:

```bash
MASKED=$(curl -s http://127.0.0.1:8000/v1/guard/redact \
  -H "Authorization: Bearer sk-shield-demo" -H "X-Session-ID: first-run" \
  -d '{"texts": ["Email sarah@example.com about card 4111 1111 1111 1111."]}')
echo "$MASKED"

curl -s http://127.0.0.1:8000/v1/guard/rehydrate \
  -H "Authorization: Bearer sk-shield-demo" -H "X-Session-ID: first-run" \
  -d "$MASKED"
```

```
{"texts":["Email sonya94@example.org about card 4232219968948315767."]}
{"texts":["Email sarah@example.com about card 4111 1111 1111 1111."]}
```

The first line holds a made-up email and card number, different on every run. The second
line is your text again.

`first-run` is fine for this check only. The session id selects the stored values: anyone who
sends the same key and the same session id gets them restored. Real callers use a random id per
request or conversation, as the LiteLLM guardrail does.

### Step 2: add the guardrail to LiteLLM's `config.yaml`

```yaml
guardrails:
  - guardrail_name: llm-shield
    litellm_params:
      guardrail: llm_shield_proxy
      mode: [pre_call, post_call]
      default_on: true
      api_base: http://localhost:8000
      api_key: os.environ/LLM_SHIELD_PROXY_API_KEY
```

Three lines decide whether it works:

- `mode` needs both halves. `pre_call` redacts the request and `post_call` restores the
  reply.
- `default_on: true` runs the guardrail on every request. Without it LiteLLM runs the
  guardrail only for requests that name it.
- `api_base` is the Shield's root URL as LiteLLM sees it, without `/v1`. If LiteLLM runs in
  a container, `localhost` is that container, not the Shield.

### Step 3: start LiteLLM with the same key

```bash
export LLM_SHIELD_PROXY_API_KEY=sk-shield-demo
export LITELLM_MASTER_KEY="sk-$(python -c 'import secrets; print(secrets.token_hex(32))')"
litellm --config config.yaml
```

In PowerShell, set both on their own lines first:

```powershell
$env:LLM_SHIELD_PROXY_API_KEY = "sk-shield-demo"
$env:LITELLM_MASTER_KEY = "sk-" + (python -c "import secrets; print(secrets.token_hex(32))")
```

Export the keys in the same shell that starts LiteLLM. The second line makes a random master
key. LiteLLM 1.113.3 refuses to start without a master key, and it also refuses well-known
example values such as `sk-1234`. Clients send the master key to LiteLLM, as in Step 4. On
Windows, when LiteLLM's output goes to a file or a service, set `PYTHONUTF8=1` first. Without
it LiteLLM 1.113.3 can stop at start-up with a `UnicodeEncodeError`.

### Step 4: is it on?

A reply looks the same whether the guardrail ran or not, so ask the Shield instead. Send one
request through LiteLLM the way you normally do, or with curl from the shell of Step 3. Use a
model name from your `model_list`:

```bash
curl -s http://localhost:4000/v1/chat/completions \
  -H "Authorization: Bearer $LITELLM_MASTER_KEY" -H "Content-Type: application/json" \
  -d '{"model": "my-model", "messages": [{"role": "user", "content": "Email sarah@example.com"}]}'
```

Then, within a minute:

```bash
docker logs --since 1m shield 2>&1 | grep "guard/"
```

If the Shield runs from pip, look at its console for the same two lines.

```
INFO:     172.17.0.1:41468 - "POST /v1/guard/redact HTTP/1.1" 200 OK
INFO:     172.17.0.1:41468 - "POST /v1/guard/rehydrate HTTP/1.1" 200 OK
```

One `redact` line and one `rehydrate` line for the request mean it is on. Each redact also
writes a `PII_REDACTION_EVENT` audit line with `"path": "v1/guard/redact"`. A streamed reply
shows `rehydrate/stream` lines in place of `rehydrate`. Anything else:

| What you see | What it means | What to do |
|---|---|---|
| No `guard/` lines, and replies look normal | LiteLLM never called the Shield. Requests are reaching the provider unredacted. | Look for `Skipping guardrail` in LiteLLM's startup log: if it is there, LiteLLM is older than 1.106.0, see [Older LiteLLM versions](#older-litellm-versions). If it is not, add `default_on: true`. |
| A `redact` line and no `rehydrate` line. Replies contain made-up emails or numbers. | `mode` lists `pre_call` only. | Set `mode: [pre_call, post_call]`. |
| Every request fails with `LLM Shield Proxy returned 401; blocking the request.` | The key LiteLLM sends is not in the Shield's `VALID_VIRTUAL_KEYS`. | Give `LLM_SHIELD_PROXY_API_KEY` and `VALID_VIRTUAL_KEYS` the same value. Check that the variable is exported in the shell or service that starts LiteLLM: LiteLLM gives no warning when it is missing. Since 1.11.0, when the key is the reason, the Shield logs a WARNING that says which it was: `no key was sent`, or the header that held a key not in `VALID_VIRTUAL_KEYS` (at most one a minute for each route and reason). It never logs the key. |
| Every request fails with `LLM Shield Proxy is unreachable; blocking the request.` | LiteLLM cannot reach `api_base`. | If LiteLLM runs in a container, put both containers on one Docker network and use the Shield's container name: `api_base: http://shield:8000`. |
| A long session fails with `LLM Shield Proxy returned 413; blocking the request.` | One request was over a Shield limit. The Shield logs a WARNING line that names the limit, the setting that raises it and its value (at most one a minute for each route and setting). | Raise that setting: see [Known limits](#known-limits). |
| Every request fails with `LLM Shield Proxy returned 404; blocking the request.` | `api_base` ends in `/v1`, so LiteLLM calls `/v1/v1/guard/...`. Before 1.9.0 the Shield answered `500`, or passed the call to the provider when a provider key was set. | Set `api_base` to the Shield's root URL, such as `http://localhost:8000`. |
| Some replies hold made-up emails or numbers, while `redact` and `rehydrate` lines are there | The restore reached a Shield process that does not hold the values: another worker or replica, or a restart. | Set `REDIS_URL`: see [Before you send real traffic](#before-you-send-real-traffic). |
| A streamed reply stops part-way with `returned 429` or `is unreachable` | The Shield refused or missed one of the per-chunk calls. | See [Before you send real traffic](#before-you-send-real-traffic). |

Only the first row means data is reaching the provider. In the others the request is
redacted or blocked, or the reply is not fully restored.

Tested with LiteLLM 1.115.1 on 2026-12-29: a running LiteLLM proxy with this configuration,
streamed and not streamed. The `litellm-contract` workflow repeats it every week.

Did this work first time? If not,
[tell me what was missing](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new?template=first-run-feedback.yml).
Running it? [Say where](../adopters.md), in one line. Anonymous is fine.

## Upgrading the Shield

Update the Shield on its own. LiteLLM's `config.yaml` does not change: keep
`guardrail: llm_shield_proxy`, `mode`, `default_on` and `api_base` as they are.

1. Update and restart the Shield as in [Step 1](#step-1-start-the-shield). Use 1.9.1 or later.
2. Remove `ALLOW_INSECURE_SHIELD_ENCRYPTION_KEY` from your settings. 1.9.0 and later ignore it
   and print one line.
3. If `SHIELD_ENCRYPTION_KEY` is an example value, such as 64 zeros, replace it. 1.9.0 and
   later refuse to start with it and print a clear message. Make a new key:

   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

4. The guard limits went up in 1.9.0, from 256 texts and 1,000,000 characters to 4096 texts and
   8,000,000 characters. See [Known limits](#known-limits).
5. LiteLLM `azure/*` models pointed at the Shield get `401` on 1.9.x, because LiteLLM sends the key
   in the `api-key` header. 1.10.0 and later accept it.
6. Check that it runs with [Step 4](#step-4-is-it-on).

## Before you send real traffic

- **LiteLLM 1.106.0 or later.** Check that LiteLLM's startup log has no `Skipping guardrail`
  line. An older LiteLLM starts without the guardrail and sends everything unredacted.
- **Set `REDIS_URL` when the Shield can restart or runs more than one process** (`WORKERS`
  above 1, or several replicas). Without it each process keeps its own stored values. A
  restore that reaches another process, or comes after a restart, gives the text back
  unchanged, so the reply keeps the made-up values with no error. The container image and
  the `llm-shield-proxy` command print a WARNING at start-up when `WORKERS` is above 1
  without `REDIS_URL`. The Shield counts each such restore in
  `llm_shield_guard_restore_without_vault_total` and logs it at most once a minute.
- **Size the two guard limits.** One request may carry 4096 texts and 8,000,000 characters
  (`GUARD_MAX_TEXTS_PER_REQUEST`, `GUARD_MAX_TOTAL_TEXT_CHARS`). The time a call takes grows
  with its size. A restore also grows with the number of values stored for the session.
  LiteLLM waits at most 10 s for each Shield call; this is fixed in its code. A slower call
  shows as `LLM Shield Proxy is unreachable`, not as `413`. Set both limits to the largest
  request you really send, and time that request against your own Shield: a request over
  the limits then gets a clear `413` instead of a timeout.
- **Large batches queue; ordinary ones do not.** One process works on at most
  `GUARD_MAX_CONCURRENT_BATCHES` (2) batches of more than `GUARD_SMALL_BATCH_MAX_CHARS`
  (1,000,000) characters at a time and queues the other large ones. A stream step counts
  the same way, by its carry plus its text. A batch or stream step of up to 1,000,000
  characters, the most 1.8.0 accepted, never waits for a slot. A large batch waits for the
  large ones queued before it, so its answer can come after LiteLLM's 10 s even when its
  own work is shorter; LiteLLM then blocks that request. If large requests often arrive
  together, add processes or replicas with `REDIS_URL`.
- **A 413 means one request was over a limit.** LiteLLM shows only `returned 413`. The
  Shield's log has a WARNING line naming the limit, the setting to raise and its current
  value. It can be `GUARD_MAX_TEXTS_PER_REQUEST`, `GUARD_MAX_TOTAL_TEXT_CHARS`,
  `MAX_PAYLOAD_SIZE_BYTES`, `PAYLOAD_MAX_SCAN_CHARS` or `VAULT_MAX_ENTRIES_PER_SESSION`. A
  restore over its 16 MiB output limit has no setting; the line says so.
- **Check that it ran** with one line: `docker logs --since 1m shield 2>&1 | grep guard/redact`
  shows a `POST /v1/guard/redact` line and a `PII_REDACTION_EVENT` audit line for each redact
  call. A request with a system prompt can make two redact calls, so two of each.
- **Each redact writes an audit record and counts the redaction metric.** Since 1.9.0 every
  completed `/v1/guard/redact` call writes one `PII_REDACTION_EVENT` line with
  `"path": "v1/guard/redact"` and adds its counts to `llm_shield_pii_redacted_total`. Before,
  the guard routes wrote neither. The record holds counts by entity type, never a value. It
  counts the values that call stored as new in the session: a value an earlier call already
  stored counts 0. With `REDIS_URL`, two calls on one session that store the same new value
  at the same moment, on one replica or several, count it once in `SYNTHETIC` mode (the
  default). In `STRUCTURAL_TAG` mode each of those calls stores its own placeholder for the
  value, and each counts it. `SYNTHETIC` does the same when every stand-in for the value is
  already taken by other values in the session. With `SCRUB`, `HMAC` or `STATELESS_CRYPTO`
  nothing is stored, so each call counts its own distinct values. (On the provider routes a
  value counts in every request that has it replaced.) A refused redact writes no record. A redact that
  stores values and then fails (`500` `redaction_error`, `413` at
  `VAULT_MAX_ENTRIES_PER_SESSION`, or the `500` `audit_error` described next) writes no record
  either, but the values it stored stay in the session, so a retry records them as 0. With
  `AUDIT_DURABILITY` set to `durable` or `required`, a redact whose record cannot be written
  is refused with `500` (`audit_error`) and returns no text. Rehydrate calls write no record.
- **Streaming makes one Shield call per chunk.** A Shield restart or deploy during a stream
  cuts that stream; run more than one replica with `REDIS_URL` so one can restart while the
  other serves. With `ENABLE_RATE_LIMITING=true` these calls use their own bucket
  (`GUARD_STREAM_RATE_LIMIT_RPM`, `GUARD_STREAM_RATE_LIMIT_BURST`, ten times the request limit
  by default), so a long stream is not cut by the request limit.

## Older LiteLLM versions

It ships in LiteLLM 1.106.0 (released 2026-10-18) and later; 1.105.x and earlier do not include
it. On a LiteLLM without the module, that config does not stop the proxy: LiteLLM logs one
error line, `Skipping guardrail 'llm-shield': invalid configuration, proxy is starting WITHOUT
this guardrail: Unsupported guardrail: llm_shield_proxy`, starts, and every request reaches the
provider unredacted (seen on 1.105.0). Check that line is absent from the startup log before
sending anything real.
On those versions, use one of the two wirings below. Neither changes a file in LiteLLM's
repository.

| | Built-in guardrail | In-process guardrail | Generic guardrail API |
|---|---|---|---|
| Wiring | `guardrail: llm_shield_proxy` | LiteLLM loads a class from this repository's example by dotted path | LiteLLM calls an HTTP endpoint that follows its contract |
| LiteLLM version | 1.106.0 or later (first release with commit `d9467067`) | any with custom guardrails | any with `generic_guardrail_api` |
| What runs beside the proxy | nothing | nothing (you mount one file) | a small shim process |
| Guardrails dashboard card | yes | no | no |
| Listed in LiteLLM's docs | yes | no | no |
| Streaming restoration | yes | yes | yes, opt-in on both sides |
| Tool-call arguments | redacted and restored | redacted and restored | request blocked when they hold a value to redact (see below); not restored in the reply |

## In-process guardrail

LiteLLM imports the class itself, so the file must be importable by the proxy process. Copy or
mount `examples/integrations/litellm/litellm_guardrail.py` where the proxy can reach it. LiteLLM
documents this pattern for custom guardrails:

```shell
-v $(pwd)/litellm_guardrail.py:/app/litellm_guardrail.py
```

It is an example artifact rather than a module of the published package, because it imports
LiteLLM at module scope and `tests/ootb/_import_every_module.py` requires every packaged module to
import on a wheel-only install.

```yaml
guardrails:
  - guardrail_name: "llm-shield"
    litellm_params:
      guardrail: litellm_guardrail.LLMShieldProxyGuardrail
      mode: ["pre_call", "post_call"]
      default_on: true
      api_base: http://localhost:8000
      api_key: os.environ/LLM_SHIELD_PROXY_API_KEY
```

`mode` takes both halves on one entry. `pre_call` redacts the outbound request and
`post_call` restores the reply; registering `pre_call` alone redacts the request and
hands the placeholders straight back to the caller.

See `examples/integrations/litellm/config.guardrail.yaml`.

## Generic guardrail API

LiteLLM's built-in `generic_guardrail_api` posts to
`/beta/litellm_basic_guardrail_api` on a base URL you give it. The shim in
`examples/integrations/litellm/litellm_guardrail_shim.py` answers that contract and
forwards to the Shield's existing `/v1/guard/redact` and `/v1/guard/rehydrate`
endpoints, so nothing new touches the vault.

```shell
export SHIELD_BASE_URL=http://127.0.0.1:8000
export SHIELD_API_KEY=<a virtual key configured on the Shield>
export LITELLM_GUARDRAIL_SHIM_KEY=<the key LiteLLM sends as x-api-key>
uvicorn litellm_guardrail_shim:app --host 127.0.0.1 --port 8100
```

```yaml
guardrails:
  - guardrail_name: "llm-shield"
    litellm_params:
      guardrail: generic_guardrail_api
      mode: ["pre_call", "post_call"]
      api_base: http://127.0.0.1:8100
      api_key: os.environ/LITELLM_GUARDRAIL_SHIM_KEY
      unreachable_fallback: fail_closed
```

Give the shim its **own** Shield virtual key. The Shield scopes a vault by
`(session_id, virtual_key_id)`, so every caller through one shim shares a key and
session isolation rests on LiteLLM's per-call id. Keep the shim on loopback or a
private interface, and treat its key as equivalent in power to the Shield key it
uses. See `examples/integrations/litellm/config.generic_guardrail.yaml`.

Tool calls on this path:

- **In the request.** The shim checks the arguments of every tool call in the request,
  such as an earlier assistant turn. If none holds a value to redact, the request goes on
  as before. If one does, the shim blocks the request with a message that names the
  built-in and the in-process guardrail. It blocks on every LiteLLM version, because
  LiteLLM 1.105.0 and older ignore the tool calls a guardrail returns, and the shim cannot
  tell which version calls it. Before 1.12.0 the shim did not check them, and they reached the provider as written.
- **`SHIM_TOOL_CALL_WRITE_BACK=true`** makes the shim return the redacted tool calls
  instead of blocking. Set it only on a LiteLLM that writes them back: 1.113.3 does on
  `/v1/chat/completions`. On an older LiteLLM it sends the original arguments to the
  provider, with no error.
- **In the reply.** The shim does not restore tool-call arguments. A stand-in the model
  writes into them reaches the client as a stand-in, with no error.

`GENERIC_GUARDRAIL_CONTRACT.md` records the source-level reasons. If your workload calls
tools whose arguments carry redactable text, use the built-in or the in-process guardrail,
which restore them.

## Streaming

The built-in guardrail restores streams through its own streaming hook and needs none of the
settings below. On the in-process and generic wirings, streaming restoration is opt-in, because
the defaults break it silently:

- LiteLLM's `streaming_transform_mode` defaults to `block_only`, which **discards a
  rewriting guardrail's output on the streaming path**. Set `incremental_diff`.
- `streaming_sampling_rate` defaults to `5`, i.e. one chunk in five. Set `1`.
- On the generic path the shim also needs `SHIM_STREAMING_REHYDRATION=true`. LiteLLM's
  request carries no "am I streaming" field, so the shim cannot infer it, and applying
  a holdback to a non-streaming response would withhold a tail that never gets flushed.

The shim makes two calls to the Shield per round while streaming, because LiteLLM
forces the holdback to 0 on the final round and emits the withheld region verbatim. If
that region were the raw placeholder, every reply ending on a redacted value would
finish by showing the user a placeholder, which is the failure this product exists to
prevent. `tests/integrations/litellm/test_streaming_holdback.py` proves both the
mapping and that the naive single-call version really does reproduce that defect.

## Known limits

- **A request with more than 4096 texts, or more than 8,000,000 characters, is blocked.** The
  built-in and in-process guardrails send the texts of one request to `/v1/guard/redact` in
  one batch: every message, tool argument and tool result. System prompts and tool
  descriptions go in a second batch. The Shield answers `HTTP 413` and the guardrail blocks the
  request with this message: `LLM Shield Proxy returned 413; blocking the request.` The
  Shield's 413 message and one WARNING line in its log name the limit, the setting that raises
  it and its current value. Raise `GUARD_MAX_TEXTS_PER_REQUEST` or `GUARD_MAX_TOTAL_TEXT_CHARS`
  on the Shield and restart it. The Guard API table in [Deployment Configuration](/docs/deployment)
  describes both. 1.8.0 used 256 texts and 1,000,000 characters. The generic guardrail shim
  keeps its own copy of the two limits in `litellm_guardrail_shim.py`: since 1.11.0 they are
  the Shield's defaults, 4096 and 8,000,000 (before, 256 and 1,000,000). If you raise them on
  the Shield, raise them there as well on that wiring. On the shim each tool call in the
  request counts as one entry toward the 4096, with arguments or without, and its arguments
  count toward the 8,000,000 characters; over either limit the shim answers `HTTP 413` itself.
  When the Shield refuses a batch the shim sent, the shim blocks the request with
  `LLM Shield returned 413; blocking the request.`
- **Input of an earlier tool call, Anthropic format.** A conversation sent to `/v1/messages`
  holds the model's earlier tool calls as `tool_use` blocks. The in-process guardrail checks
  their `input` with its field names, so a text in a field called `password` is replaced too.
  Numbers are checked like text, and a ten-digit id can be taken for a phone number. In the default
  masking mode a replaced number goes out as another number and comes back as the number the
  client sent. `STRUCTURAL_TAG` and `STATELESS_CRYPTO` give the digits back as text, and `SCRUB` and
  `HMAC` keep the mark. A decimal whose stand-in ends in a zero goes out as sent, because that
  stand-in could not be restored.
  If the redacted input cannot be read back as JSON of the same shape, it checks each value of
  that input on its own, in a second call. If that cannot be put back either, it blocks the request with
  `LLM Shield Proxy could not redact the input of an earlier tool call; blocking the request.`
  The built-in guardrail checks each value without its field name: an email address, a key in a
  known format or a `NAME=value` line is replaced, and a value that only its field name gives
  away, such as one in a field called `password`, is not. For such conversations use the
  [in-process guardrail](#in-process-guardrail) or point the client at the Shield directly.
- **What the in-process guardrail does not replace.** These go to the provider as written:
  - in the input of an earlier tool call, a value in a list under a field called `password`
    (`{"password": ["..."]}`) that only the field name gives away
  - in the same place, a `Basic` value in a field called `Authorization`, and a `Bearer` token there
    unless it is long (about 40 random characters) or in a known key format. In a command line,
    such as `curl -H 'Authorization: Basic ...'`, both are replaced
  - the text of a `document` block
  - a tool's parameter schema. The tool's own description is checked
- **Do not set `scan_raw_request` or `run_in_parallel` on the `llm_shield_proxy` guardrail.**
  With `scan_raw_request: true`, LiteLLM throws the redaction away and sends the original
  request to the provider. It logs only a WARNING line. With `run_in_parallel: true`, the
  reply is not restored, so the client gets the stand-ins, with no error. Measured with
  LiteLLM 1.106.0, 1.108.30 and 1.113.3.
- **A restored value inside a tool call's `arguments` is spliced into a JSON string.** The
  arguments are a JSON document, so a restored value containing a double quote, a backslash
  or a newline can leave that document unparseable by a strict parser. The Shield's own JSON
  rehydration has the same property. Escaping is deliberately not applied as a fix: a
  streamed fragment is an arbitrary slice of a JSON document, so the code cannot tell whether
  the position it writes is inside a string literal, and escaping unconditionally would
  corrupt the values that are not.
- **The generic guardrail API path blocks a request whose tool-call arguments hold a value
  to redact, and does not restore tool-call arguments in a reply**, see above.
- **LiteLLM's `incremental_diff` mode covers string `delta.content` only**, so streamed
  tool-argument restoration through that path is out of scope upstream. The in-process
  guardrail restores them per tool call.

## Further reading

- [LLM Shield Proxy guardrail](https://docs.litellm.ai/docs/proxy/guardrails/llm_shield_proxy):
  LiteLLM's page for the built-in guardrail, including the LiteLLM SDK path
- `examples/integrations/litellm/GENERIC_GUARDRAIL_CONTRACT.md`: the LiteLLM contract,
  read out of LiteLLM's source
- `examples/integrations/README.md`: the other integration examples
