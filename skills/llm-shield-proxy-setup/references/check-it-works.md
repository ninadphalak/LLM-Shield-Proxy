# Check that it works

Use invented data only. Do the checks in this order: parts 1 to 3 before the application uses the proxy,
part 4 after it was switched. Report each result as it is. For a sidecar in Kubernetes, use the commands in
[run-sidecar.md](run-sidecar.md#4-start-it-and-check).

## 1. The program works on this machine

Use the one line that fits. The first is for pip. All need version 1.9.0 or later:

```bash
llm-shield-proxy demo
docker run --rm ghcr.io/ninadphalak/llm-shield-proxy:vX.Y.Z demo
docker compose exec llm-shield llm-shield-proxy demo
kubectl -n <namespace> exec deployment/llm-shield-llm-shield-proxy -- llm-shield-proxy demo
```

It needs no key and sends nothing off the machine. It prints what the application sent, what the
provider received and what the application got back. Exit status 0 means that every value was replaced
and restored. Show the person the output.

## 2. The leak check

This starts a trial copy of the proxy. The check plays the model provider, so it sees exactly what the
proxy sends. It calls no real model. Run it before the application uses the proxy.

With Docker, use the version of the plan:

```bash
docker run -d --name shield-trial \
  -e VALID_VIRTUAL_KEYS=sk-shield-demo \
  -e UPSTREAM_BASE_URL=http://127.0.0.1:8765 \
  -e UPSTREAM_API_KEY=unused \
  ghcr.io/ninadphalak/llm-shield-proxy:vX.Y.Z

docker exec shield-trial pii-leak-benchmark selfcheck --wait 60 \
  --target-base-url http://127.0.0.1:8000/v1 --target-api-key sk-shield-demo

docker rm -f shield-trial
```

With pip. Run it in a new empty folder outside your project: the trial proxy reads a `.env` in its folder or above it. The first three settings keep test records out of a real audit log and telemetry collector.

```bash
AUDIT_DURABILITY=best_effort AUDIT_DURABLE_PATH= TELEMETRY_ENABLED=false \
  UPSTREAM_BASE_URL=http://127.0.0.1:8765 UPSTREAM_API_KEY=unused VALID_VIRTUAL_KEYS=sk-demo \
  llm-shield-proxy --host 127.0.0.1 --port 4000 &

pii-leak-benchmark selfcheck --wait 60 --target-base-url http://127.0.0.1:4000/v1 --target-api-key sk-demo
```

Stop the trial proxy afterwards. For Windows PowerShell, use the
[PowerShell version](https://llmshieldproxy.com/docs/conformance/ci).

Expect `CLEAN`. `LEAK`, `CHECK FAILED` and `NOT MEASURED` are not passes. `NOT MEASURED` means the check
got no traffic from the proxy.

## 3. The proxy that was set up

First ask whether it is ready. In Kubernetes, open a way to it with
`kubectl -n <namespace> port-forward svc/llm-shield-llm-shield-proxy 8000:8000`.

```bash
curl -s http://127.0.0.1:8000/readyz
```

It answers with HTTP 200 when the proxy can serve. In Compose with no published port,
`docker compose ps` shows whether the service is healthy.

Then redact one invented text with the running settings. This calls no provider.

In Compose with no published port, run it in the container. It needs no key:

```bash
docker compose exec llm-shield llm-shield-proxy redact "Email sarah@example.com about card 4111 1111 1111 1111."
```

Otherwise ask the proxy itself, which checks the client key too. It runs in a shell
that has the client key in `SHIELD_CLIENT_KEY`, so the person may have to run it. It is the
client key that the person stored. With one client key, these set it without showing it. The first is for
the shell that starts the proxy, the second for Kubernetes:

```bash
export SHIELD_CLIENT_KEY="$VALID_VIRTUAL_KEYS"
export SHIELD_CLIENT_KEY="$(kubectl -n <namespace> get secret llm-shield-keys -o jsonpath='{.data.VALID_VIRTUAL_KEYS}' | base64 -d)"
```

Then:

```bash
curl -s http://127.0.0.1:8000/v1/guard/redact \
  -H "Authorization: Bearer $SHIELD_CLIENT_KEY" -H "X-Session-ID: first-run" \
  -d '{"texts": ["Email sarah@example.com about card 4111 1111 1111 1111."]}'
```

The answer holds a made-up address and a made-up card number. This is what the provider would see.

Then do the same with invented text shaped like the project's own, with its ids and names in it. Show the person
what is replaced and what is not. [tune-detection.md](tune-detection.md) has the commands and the settings.

## 4. The application goes through the proxy

This makes one real call to the provider, which can cost a little. Tell the person first.

Send this message through the application itself: `Repeat this address: sarah@example.com`. The
application should show `sarah@example.com`. That alone proves nothing: a request that went past the
proxy looks the same. So look in the proxy's log too:

```bash
docker logs shield 2>&1 | grep -o '"entity_breakdown": {[^}]*}'
docker compose logs llm-shield | grep -o '"entity_breakdown": {[^}]*}'
kubectl -n <namespace> logs -l app.kubernetes.io/name=llm-shield-proxy --tail=-1 | grep -o '"entity_breakdown": {[^}]*}'
```

Use the one line that fits. The `kubectl` line reads every pod of the proxy. With pip, look at
the terminal of the proxy. Expect `"entity_breakdown": {"EMAIL": 1}`. The log holds the type and the count, not the value. The `curl`
check in part 3 also writes such a line, so compare before and after. No new line means that the application does
not go through the proxy.

With the LiteLLM guardrail, look instead for one `guard/redact` line and one `guard/rehydrate` line for
the request.

Last, search the project once more for the provider's host name. A client that still has it goes past the
proxy. The proxy's own `UPSTREAM_BASE_URL` is right to have it. Tell the person about notes, such as a
README, that still describe the old way.

## If something is wrong

| What you see | What to do |
| :--- | :--- |
| `401`, `Invalid Proxy API Key` | The client's key is not in `VALID_VIRTUAL_KEYS`. Compare where both come from, not the values. |
| `403`, `Unauthorized virtual key` | A policies file is in force and gives this key no role. See [different rules](choose-settings.md#different-rules-for-each-team-or-application). |
| `413` | The request is over a size limit. The message names it: `MAX_PAYLOAD_SIZE_BYTES` for "payload exceeds", `PAYLOAD_MAX_SCAN_CHARS` for "more text than the proxy scans". Send less, or raise that setting. |
| `400`, `multipart_not_supported` (`Invalid JSON body` up to 1.15.0) | The proxy refuses form uploads, such as to `/v1/files`. Send the file inside the message. A PDF or Word file there is read only with `DOCUMENT_SCAN` on. |
| `426`, `websocket_not_supported` | The proxy has no Realtime API. That client connects to the provider directly, unscanned. |
| `400` (`500` up to 1.15.0), `Upstream provider API Key is missing` | Set the provider key where the proxy runs, under the name for that provider. |
| `Upstream provider answered HTTP 401` | The provider refused the provider key. The person checks it. |
| `503` with `REDIS_URL` set | The proxy cannot reach Redis. |
| `503`, `Could not connect to the upstream provider` | The proxy cannot reach `UPSTREAM_BASE_URL`, or does not trust its certificate. For a certificate of the company's own, see [https.md](https.md#a-provider-or-gateway-with-a-private-certificate). |
| A value was replaced that should have stayed | See [tune-detection.md](tune-detection.md#a-value-was-replaced-that-should-have-stayed). The person decides: what stays is sent to the provider. |
| A value reached the provider that is an id, project or client of their own | Add a pattern: [tune-detection.md](tune-detection.md#their-own-ids-project-names-and-client-names). |
| A reply shows a made-up value, or a tag such as `[EMAIL_1]` | See [tune-detection.md](tune-detection.md#a-reply-shows-a-made-up-value-or-a-stand-in). |
| Long conversations are slow | Each turn scans the whole conversation. Set `SCAN_CACHE_ENABLED` to `true` and send an `X-Session-ID` header. A name model or name service adds time too. |
| The proxy does not start | Its last log line names the setting. |
| LiteLLM: no `guard/` lines | LiteLLM did not call the proxy. Check its version and `default_on: true`. |
| LiteLLM: `404` for each call | `api_base` must not end in `/v1`. |

More: [troubleshooting](https://llmshieldproxy.com/docs/troubleshooting).
