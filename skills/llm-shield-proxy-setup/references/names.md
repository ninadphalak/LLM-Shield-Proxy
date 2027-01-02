# Names of people

Read this when the text holds names of people that the provider must not see. With the default settings the proxy
sends names as written. It adds to the file for the way of running.

## Tell the person first

- It costs memory, and time for each request.
- **No model finds every name.** It misses some, and it takes some other words for names, such as names of teams or
  systems. A name that is missed is sent.
- The local name model misses most names in lower case or in capitals. The page
  [Names in European languages](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/names-in-european-languages)
  has figures for seven languages.
- Names in a streamed reply are not looked for with a name service. Names that the proxy replaced in the request are
  put back in every reply.

## Choose one

| | Name service | Local name model |
| :--- | :--- | :--- |
| What it is | A second program that the person runs, such as Microsoft Presidio. The proxy asks it for each text. | A model file that the proxy loads itself. |
| Fits | Docker, Compose, Kubernetes, or a service that is there already | pip, with no second program |
| Needs | 1.13.0 or later. Presidio: an image of about 1.6 GB on disk and about 800 MB of memory when idle. | The extra `llm-shield-proxy[ner]` and two files that the person downloads. The published image cannot run it. |
| Who sees the text | The service gets it before anything is replaced. **It must run in the person's own network.** | Only the proxy. |

*Recommended: Presidio as a name service, or the local model with pip.*

## A name service

**One Docker container.** Put both in one network. The service publishes no port. Pin a version of the image from
[Presidio](https://microsoft.github.io/presidio/).

```bash
docker network create llm-shield-net
docker run -d --name presidio-analyzer --network llm-shield-net mcr.microsoft.com/presidio-analyzer:<version>
```

Then add these options to the `docker run` of the proxy:

```bash
--network llm-shield-net \
-e NER_PLUGIN_URL=http://presidio-analyzer:3000/analyze \
```

**pip:** start the service with `-p 127.0.0.1:5002:3000` in place of `--network`, and set
`NER_PLUGIN_URL=http://127.0.0.1:5002/analyze` for the proxy.

**Docker Compose:** add this. The network `names` has no way out, so the service can send the text nowhere.

```yaml
services:
  presidio-analyzer:
    image: mcr.microsoft.com/presidio-analyzer:<version>
    networks: [names]
    restart: unless-stopped
  llm-shield:
    environment:
      NER_PLUGIN_URL: http://presidio-analyzer:3000/analyze
    depends_on:
      presidio-analyzer:
        condition: service_healthy
    networks: [default, names]

networks:
  names:
    internal: true
```

If the application's service names its own networks, put `llm-shield` in one of them too.

**Kubernetes:** the chart does not install the service. Show the person a Deployment and a ClusterIP Service for the
same image, in the proxy's namespace: port 3000, a readiness probe on `/health`, a memory request of 1 GiB or more, and
no Ingress. After a yes, apply it, and add this to the values file:

```yaml
extraEnv:
  - name: NER_PLUGIN_URL
    value: http://presidio-analyzer.<namespace>.svc:3000/analyze
```

With `networkPolicy.enabled`, also allow port 3000 to these pods in `networkPolicy.extraEgress`.

Another service must speak the same JSON. The
[name service page](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/bring-your-own-name-model#the-contract-version-1)
has the format and an example with spaCy.

| Need | Setting | Default |
| :--- | :--- | :--- |
| What happens when the service fails | `NER_PLUGIN_ON_ERROR` | `refuse` |
| Longest wait for one text, in seconds | `NER_PLUGIN_TIMEOUT_SECONDS` | `2.0` |
| The language that is sent with each text | `NER_PLUGIN_LANGUAGE` | `en` |
| A key for the service. The person sets it. | `NER_PLUGIN_API_KEY` | not set |

- **When the service fails,** `refuse` answers the request with HTTP 503 and sends nothing to the provider. So the
  service must be up whenever the application is. With `warn` the request goes on with its names as written. That is
  the person's decision.
- Presidio's image knows English only. Another language needs a configuration of Presidio of its own. Without it, each
  request gets HTTP 503.
- The proxy does not start if the service has a public address. Do not get past that with
  `NER_PLUGIN_ALLOW_PUBLIC_HOST`, unless the host is the person's own and they say yes.

## The local name model

pip only, with Python 3.11 to 3.14. The steps are in
[turn on the model](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/tier-3-quantized-onnx-bert-ner#turn-on-the-model-ci-tests):
install `"llm-shield-proxy[ner]==X.Y.Z"`, download `model.onnx` and `tokenizer.json` into one folder, and check both
checksums. The download is about 140 MB from Hugging Face, so it needs a yes. Stop if a checksum is wrong. Then set:

```dotenv
ENABLE_TIER3_ONNX_NER=true
ONNX_MODEL_PATH=/srv/llm-shield/names/model.onnx
```

- If a file or the extra is missing, the proxy does not start and says why.
- It also finds names of organizations and places, and these are replaced too. Look at the result with text like the
  project's own.
- A very long text gets HTTP 413 that names `ONNX_MAX_WINDOWS_PER_TEXT`. A higher value lets it through and takes longer.
- For a container, the person builds an image of their own from the published one. The same page has the options.

## Check it

1. The start-up log says `Names detected: yes`. For a service it also says `Name service:` with its address. The
   proxy has not called the service at that point, so this alone proves nothing.
2. Redact an invented name, in the way of [part 3](check-it-works.md#3-the-proxy-that-was-set-up):

   ```bash
   curl -s http://127.0.0.1:8000/v1/guard/redact \
     -H "Authorization: Bearer $SHIELD_CLIENT_KEY" -H "X-Session-ID: names-check" \
     -d '{"texts": ["Escalate to Maria Lopez."]}'
   ```

   The answer holds another name.
3. Put it back. Use the text of that answer and the same session:

   ```bash
   curl -s http://127.0.0.1:8000/v1/guard/rehydrate \
     -H "Authorization: Bearer $SHIELD_CLIENT_KEY" -H "X-Session-ID: names-check" \
     -d '{"texts": ["<the text of the first answer>"]}'
   ```

   It must say `Maria Lopez` again.
4. Do step 2 with names and sentences like the project's own, still invented. Show the person what is missed and what
   is replaced by mistake. To keep a word, see
   [tune-detection.md](tune-detection.md#a-value-was-replaced-that-should-have-stayed).

If a request gets HTTP 503 `DLP Inspection Failure`, or step 2 says `Redaction failed`, look at `/readyz`. With
`name_redaction` on `degraded`, the last call to the service failed, and the text beside it says how. `/readyz` still
answers HTTP 200 then, so tell the person to watch `llm_shield_ner_plugin_calls_total` in `/metrics`. If the reason is
`timeout`, the service is too slow or not up: raise `NER_PLUGIN_TIMEOUT_SECONDS`, or give it more processor time.
