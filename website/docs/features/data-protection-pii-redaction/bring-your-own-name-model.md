# Bring Your Own Name Model

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does

Names (`PERSON`) are the one kind of personal data a pattern cannot find. Out of the box the
proxy finds them only with an ONNX model file you supply
([Tier 3 ONNX](tier-3-quantized-onnx-bert-ner.md)). With `NER_PLUGIN_URL` you can use any
name-detection service instead: [Microsoft Presidio](https://microsoft.github.io/presidio/),
a spaCy or Hugging Face model behind a small web server, or a model of your own. The proxy
sends each text to the service and redacts the names it gets back, the same way it redacts an
email address.

## The Service Sees Text Before It Is Redacted

That is the point of it, so **run the service inside your own network**, next to the proxy:

* At start-up, and before it sends any text, the proxy resolves the URL's host and checks
  that every address it gets is a loopback, private, link-local or shared (`100.64.0.0/10`)
  address, such as `10.x`, `192.168.x` or `127.0.0.1`. A Kubernetes `*.svc` name or a Docker
  service name such as `presidio-analyzer` passes because it resolves to such an address, not
  because of how it looks. It refuses to start, and refuses to send, if any address is
  elsewhere. It then connects to the address it checked, and resolves and checks again every
  30 seconds. Set `NER_PLUGIN_ALLOW_PUBLIC_HOST=true` only for a host that is yours. This check
  catches a mistyped or copied URL; it does not replace network policy.
* The proxy never sends the text through `HTTP_PROXY`/`HTTPS_PROXY`, and never follows a
  redirect from the service.
* The proxy never logs the text, the service's answer body, or `NER_PLUGIN_API_KEY`.
* Do not log request bodies in the service either. The spaCy example below logs nothing.

## Quick Start With Presidio

Presidio Analyzer's `/analyze` endpoint already speaks the contract below, so it needs no
adapter. [`examples/integrations/name-model/docker-compose.presidio.yml`](https://github.com/ninadphalak/llm-shield-proxy/blob/main/examples/integrations/name-model/docker-compose.presidio.yml)
runs Presidio on an internal network with no published port, and the proxy with:

```bash
NER_PLUGIN_URL=http://presidio-analyzer:3000/analyze
```

The start-up summary then shows `Detector tiers on: ..., 3 (name service)` and
`Names detected: yes`.

## Quick Start With spaCy

[`examples/integrations/name-model/spacy_server.py`](https://github.com/ninadphalak/llm-shield-proxy/blob/main/examples/integrations/name-model/spacy_server.py)
is a standard-library web server around any spaCy pipeline:

```bash
pip install spacy && python -m spacy download en_core_web_sm
python spacy_server.py --host 127.0.0.1 --port 5002 --model en_core_web_sm
NER_PLUGIN_URL=http://127.0.0.1:5002/analyze llm-shield-proxy
```

It counts an entity as a person when spaCy labels it `PERSON`, `PER`, `persName` (Polish),
`PRS` (Swedish) or `PS` (Korean), and prints a warning at start-up if the model has none of
these labels.

Replace its `find_names` function to serve any other model.

## The Contract (Version 1)

**Request:** `POST NER_PLUGIN_URL`, `Content-Type: application/json`, plus
`Authorization: Bearer <NER_PLUGIN_API_KEY>` when that is set:

```json
{"text": "Escalate to Ravi Kumar.", "language": "en", "entities": ["PERSON"]}
```

**Answer:** status `200` with a JSON list of spans, or an object with an `entities` list:

```json
[{"start": 12, "end": 22, "entity_type": "PERSON", "score": 0.85}]
```

* `start` and `end` are **character offsets** (Unicode code points, as Python, Presidio and
  spaCy count them), `end` exclusive. A service written in JavaScript or Java counts in UTF-16
  and must convert.
* The type may be called `entity_type` (Presidio), `type` or `label` (spaCy). `PERSON`, `PER`
  (Hugging Face), `persName` (spaCy Polish), `PRS` (spaCy Swedish) and `PS` (spaCy Korean) mean
  a name, in upper or lower case. Other types are ignored for now.
* When a span also carries `text`, it must equal the text at those offsets. Send it: it is how
  the proxy catches offsets counted the wrong way.
* Other fields are ignored.

The proxy skips text that has no letters, and keeps recent answers in memory, by a keyed
digest of the text (offsets only), so the earlier turns a chat client resends every time are
not sent to the service again (`NER_PLUGIN_CACHE_ENTRIES`). The answers kept hold at most five
names per allowed entry in total (50,000 names, about 7 MB, at the default). Past either limit
the least recently used answers are dropped, and that text is sent to the service again.

## When The Service Fails

A timeout, a refused connection, a status other than 200, a redirect, or an answer that breaks
the contract is a failure.

| What failed on | `NER_PLUGIN_ON_ERROR=refuse` (default) | `NER_PLUGIN_ON_ERROR=warn` |
| :--- | :--- | :--- |
| Request text | The request is answered **503** and nothing is forwarded. | The request is forwarded with every other redaction, but names are not redacted. A warning is logged. |
| Reply text (with `ENABLE_RESPONSE_PII_REDACTION`) | The reply is forwarded with every other redaction, but names in it are not redacted. A warning is logged. | Same. |

A streamed reply is not sent to the service at all: waiting on it would hold up every other
stream. Names in streamed replies are not redacted, and the metric below counts these as
`skipped_on_event_loop`.

`refuse` is the default because a request whose names could not be checked should not leave.
It holds with `SHIELD_FAILURE_MODE=FAIL_OPEN` too: the fallback pass asks the service again,
and if that fails the request is still answered 503. Choose `warn` when availability matters
more than names.

`/readyz` shows `name_redaction: degraded`, with a warning, while the last call failed. It does
not fail readiness. The metrics `llm_shield_ner_plugin_calls_total{result}` (`ok`, `cached`,
`timeout`, `unreachable`, `bad_status`, `bad_answer`, `host_refused`,
`skipped_on_event_loop`) and
`llm_shield_ner_plugin_seconds` show the rest.

## Configuration

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `NER_PLUGIN_URL` | none | The service's URL. Setting it turns name redaction on. |
| `NER_PLUGIN_ON_ERROR` | `refuse` | `refuse` or `warn`, as above. |
| `NER_PLUGIN_TIMEOUT_SECONDS` | `2.0` | How long to wait for one answer. |
| `NER_PLUGIN_LANGUAGE` | `en` | The `language` sent with each text. What the local name model finds in seven languages is in [Names in European languages](names-in-european-languages.md). |
| `NER_PLUGIN_API_KEY` | none | Sent as `Authorization: Bearer <key>`. |
| `NER_PLUGIN_ALLOW_PUBLIC_HOST` | `false` | Allow a host outside private ranges. |
| `NER_PLUGIN_CACHE_ENTRIES` | `10000` | Answers kept in memory; `0` turns it off. |

With `ONNX_MODEL_PATH` also set, both run and a name either one finds is redacted. A role that
sets `ENABLE_TIER3_ONNX_NER: false` in `policies.yaml`, or a profile with no `tier2_ner`
entities, turns names off for its keys, and its text is not sent to the service.

## Latency

Each text value in a request is one call to the service, made in the request's worker
thread, so a request with many messages makes many calls. In practice the cache answers the
earlier turns of a conversation, so each new turn costs about one call. With the small spaCy
model on one CPU core a call took 10 to 100 ms in our check. Measure your own model at your
expected concurrency, and set `NER_PLUGIN_TIMEOUT_SECONDS` above its p99.

## Related Tests

Tests: [`tests/test_ner_plugin.py`](https://github.com/ninadphalak/llm-shield-proxy/blob/main/tests/test_ner_plugin.py).
