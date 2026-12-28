# Behind Envoy

**This is experimental.** Say so before anything else. The project tests it with Envoy 1.36 and one configuration. Other
versions, other body modes and Istio are not tested.

Envoy keeps its place between the application and the provider. It shows each request and each reply to the proxy over a
Unix socket (`ext_proc`), and the proxy tells it what to replace.

## When it fits

Only if all model calls go through an Envoy of the person's own already, and it can run on the same machine or in the
same pod as the proxy. In every other case, point the client at the proxy: that is simpler, and does more.

| | Client calls the proxy | Behind Envoy |
| :--- | :--- | :--- |
| Values replaced in the body, the URL and the headers, and restored in the reply | yes | yes |
| Client keys, roles, rate limits | yes | Envoy's part: it decides who may call. |
| The proxy holds the provider key | yes | The application or Envoy sends the key. |
| Retries, a second provider, time limits for the provider | yes | Envoy's part: set them there. |
| Tool rules (`/v1/mcp`) | yes | Clients call `/v1/mcp` on the proxy itself, with a client key. |
| Audit log | each model request | Findings in a header or in the URL. Envoy's own access log, once turned on, has each request. |
| Metrics for requests and latency | yes | Envoy's own metrics |
| A conversation keeps its stand-ins | yes, with `X-Session-ID` | Each request stands alone. The provider sees encrypted tokens such as `[ENC_v2_...]`. |

If the person needs an audit log of each request, let the client call the proxy and not Envoy: see
[audit-ready.md](audit-ready.md).

## Set it up

1. Take [the sample](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/examples/integrations/envoy/envoy.yaml),
   and choose the tag of the version of the plan. If the person has an Envoy configuration, show them which parts go
   into it: the `ext_proc` filter, before the router, and the cluster `llm_shield_ext_proc`.
2. For a provider other than OpenAI, change `api.openai.com` in both places: the address and `sni`.
3. Keep these as they are:
   - `failure_mode_allow: false`. With `true`, Envoy sends requests on with the personal data in them whenever the
     proxy does not answer.
   - all four modes under `processing_mode`. Without them, Envoy does not show the proxy the whole request.
   - `timeout: 0s` on the route. Otherwise Envoy cuts a reply off after 15 seconds.
4. Envoy runs in group 10001. Only that group can open the socket.

As services in Docker Compose:

```yaml
services:
  llm-shield:
    image: ghcr.io/ninadphalak/llm-shield-proxy:vX.Y.Z
    environment:
      ENABLE_EXT_PROC: "true"
    volumes:
      - shield-socket:/var/run/llm-shield
    restart: unless-stopped
  envoy:
    image: envoyproxy/envoy:v1.36.13
    environment:
      ENVOY_GID: "10001"
    volumes:
      - ./envoy.yaml:/etc/envoy/envoy.yaml:ro
      - shield-socket:/var/run/llm-shield
    depends_on:
      llm-shield:
        condition: service_healthy
    restart: unless-stopped

volumes:
  shield-socket:
```

- `ENABLE_EXT_PROC` is on by default. Set it all the same: then a listener that cannot start stops the proxy, with the
  reason in the log. With pip, install `llm-shield-proxy[ext-proc]`. It does not run on Windows.
- `VALID_VIRTUAL_KEYS` stays out here, the one exception to the rule in [SKILL.md](../SKILL.md#rules-for-the-whole-job).
  Envoy does not use it, and without it the proxy answers every direct call with HTTP 401. Leave `OVERRIDE_CLIENT_AUTH`
  and `ENABLE_OPEN_BYOK_PASSTHROUGH` off, or direct calls get in. If somebody also calls the proxy itself, such as for
  `/v1/mcp`, set the keys.
- The application's base URL becomes `http://envoy:8080/v1`, or without `/v1` for the Anthropic SDK. It keeps its provider
  key. Do not publish port 8080 to other machines: this Envoy asks nobody for a key.
- A request over 1 MiB gets HTTP 413 from Envoy, until the person raises the buffer limit of the listener.

**Kubernetes:** Envoy must be in the proxy's pod. The chart has `extProc.enabled` and makes the volume
`ext-proc-socket`, but it has no value for an Envoy container. The person adds it with their own tooling. The path of
the socket is different there:
[with the Helm chart](https://llmshieldproxy.com/docs/features/secure-infrastructure-service-mesh/service-mesh-native-grpc-ext-proc-integration#with-the-helm-chart).

## Check it

First a trial that calls no provider. Copy `envoy.yaml` to `envoy.trial.yaml`. In the copy, in the cluster `llm_upstream`,
write `{address: 127.0.0.1, port_value: 8765}` and delete its `transport_socket` block. The leak check plays the provider:

```bash
docker run -d --name shield-trial -e ENABLE_EXT_PROC=true \
  -v shield-trial-socket:/var/run/llm-shield ghcr.io/ninadphalak/llm-shield-proxy:vX.Y.Z

docker exec shield-trial python -c "import urllib.request as u; print(u.urlopen('http://127.0.0.1:8000/readyz').read().decode())"
```

Repeat the second command until it shows `"ext_proc":"running"`. Only then start Envoy and the check:

```bash
docker run -d --name envoy-trial --network container:shield-trial -e ENVOY_GID=10001 \
  -v shield-trial-socket:/var/run/llm-shield -v "$PWD/envoy.trial.yaml:/etc/envoy/envoy.yaml:ro" \
  envoyproxy/envoy:v1.36.13

docker exec shield-trial pii-leak-benchmark selfcheck --wait 60 \
  --target-base-url http://127.0.0.1:8080/v1 --target-api-key unused

docker rm -f envoy-trial shield-trial
docker volume rm shield-trial-socket
```

Expect `CLEAN`. Then start the real services and send one message through the application, as in
[part 4](check-it-works.md#4-the-application-goes-through-the-proxy). The log line of that part does not come here.
Instead, stop the proxy for a moment, with the person's yes. The application must now get HTTP 500. If it still gets an
answer, it goes past Envoy, or `failure_mode_allow` is `true`.

| What you see | What to do |
| :--- | :--- |
| HTTP 500 for each call, `Permission denied` in Envoy's log | Envoy is not in group 10001. |
| HTTP 500, `No such file or directory` | The proxy is not ready yet, or the paths of the socket differ. |
| HTTP 504 | The proxy took longer than `message_timeout`. |

Watch the metric `llm_shield_ext_proc_listener`: alert when its state is anything but `running`.

More: [the Envoy page](https://llmshieldproxy.com/docs/features/secure-infrastructure-service-mesh/service-mesh-native-grpc-ext-proc-integration)
and its [limits](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/LIMITATIONS.md#mcp-and-envoy-support-are-scoped).
