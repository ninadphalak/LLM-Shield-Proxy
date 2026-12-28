# HTTPS and certificates

Read this when other machines call the proxy, when the person asks for HTTPS or client certificates, or when the
provider or gateway has a certificate from a private authority. The last case is on its own, in
[a provider or gateway with a private certificate](#a-provider-or-gateway-with-a-private-certificate).

You do not need it when only the same machine or the services of one Compose file call the proxy.

## Choose where HTTPS ends

| Way | When it fits |
| :--- | :--- |
| In front of the proxy: a load balancer, an Ingress, a web server | One is there already, or the proxy runs in Kubernetes. *Recommended then:* certificates are renewed where the person renews the others. |
| On the proxy itself | One machine or one container, with nothing in front of it. |

Ask who makes the certificate and who renews it. The person gets it from their authority. You do not open the private
key. In a git project, check that git ignores it: `git check-ignore certs/server.key` must print its name.

## In front of the proxy

The proxy keeps speaking HTTP. Then these things matter:

- Only the server in front may reach the proxy's port. On one machine keep `127.0.0.1`. In a cluster keep the
  ClusterIP Service.
- Let large requests through. The proxy takes 10 MB (`MAX_PAYLOAD_SIZE_BYTES`). Many servers take less.
- Wait longer than 120 seconds for an answer. The proxy itself waits that long for the provider
  (`HTTP_TIMEOUT_SECONDS`).
- Turn off the buffering of replies, or streamed answers arrive all at once.
- Pass the headers on, `Authorization` and those that start with `X-Shield-` among them.
- Publish only the paths that the clients need. `/metrics` stays inside.

In Kubernetes, point the person's own Ingress or Gateway at the Service `llm-shield-llm-shield-proxy`, port 8000. The
chart makes none. With `networkPolicy.enabled`, name the namespace of the Ingress in
`networkPolicy.ingressNamespaceSelector`. That also shuts out the applications in the cluster, those in the proxy's own
namespace too. To let them in, add this for each of their namespaces:

```yaml
networkPolicy:
  extraIngress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: <application namespace>
      ports:
        - port: http
```

Do not set `TLS_CERT_FILE` with the chart: its health checks use HTTP, so the pod would never be ready. If
the way inside the cluster must be encrypted too, use the cluster's service mesh.

## On the proxy itself

| Need | Setting | Default |
| :--- | :--- | :--- |
| The certificate, with the authority's chain after it in the same PEM file | `TLS_CERT_FILE` | not set |
| Its private key, without a password | `TLS_KEY_FILE` | not set |
| Let in only clients with a certificate of this authority | `CLIENT_CA_FILE` | not set |

Set the first two together. HTTPS needs both. The start-up log must say `Listen address: https://`.

**For a trial only,** this makes a certificate that nobody trusts yet. In Git Bash on Windows, put
`MSYS2_ARG_CONV_EXCL=/CN=` in front of `openssl`.

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout certs/server.key -out certs/server.crt \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,DNS:llm-shield,IP:127.0.0.1"
```

**pip:**

```bash
llm-shield-proxy --host 0.0.0.0 --port 8443 --tls-cert-file certs/server.crt --tls-key-file certs/server.key
```

On Linux and macOS, run `chmod 600` on the key. Only the proxy's user reads it.

**Docker Compose:** add this to the `llm-shield` service:

```yaml
services:
  llm-shield:
    environment:
      TLS_CERT_FILE: /certs/server.crt
      TLS_KEY_FILE: /certs/server.key
    volumes:
      - ./certs:/certs:ro
    ports:
      - "8443:8000"
    healthcheck:
      test: ["CMD", "python", "-c", "import socket; socket.create_connection(('127.0.0.1', 8000), 3)"]
```

- The health check of the image uses HTTP. Without the one above, the service stays unhealthy, and an application that
  waits for `service_healthy` does not start.
- The proxy runs as user 10001, which must be able to read the key. On Linux the person runs
  `sudo chown 10001 certs/server.key` and `sudo chmod 400 certs/server.key`.
- `"8443:8000"` opens the port to other machines. That is what the person asked for here. To keep it on this machine,
  write `"127.0.0.1:8443:8000"`.

For one container with `docker run`, use the same settings, the mount and the port as options. The proxy reads the certificate at the start only. After each renewal, restart it. Tell the person.

### Client certificates

Set `CLIENT_CA_FILE` to the authority that signs the clients' certificates. A connection without one is then cut off,
also for `/readyz` and `/metrics`, so whatever checks or reads these needs a certificate too. The client key is still
needed: the certificate opens the connection, the key says who calls.

### Check it

The start-up log must say `Listen address: https://`. Then, with the name that is in the certificate:

```bash
curl --cacert certs/server.crt https://localhost:8443/readyz
```

It answers without a warning. For a certificate of a public authority leave `--cacert` out. With client certificates
add `--cert <client.crt> --key <client.key>`. On Windows, `curl` does not take these PEM files, also not in Git Bash.
There, check from WSL or with the application.

Do the other checks of [check-it-works.md](check-it-works.md) with this address and the same options.

### The clients

Each client gets the new address, with `https://` and a name that is in the certificate. For a public authority that is
all. For a private one, the client must know it. Set this in the client's environment, with the authority's PEM file:

| Client | Variable |
| :--- | :--- |
| Python, OpenAI and Anthropic SDK | `SSL_CERT_FILE`. It replaces the public list for that process. |
| Python with `requests` | `REQUESTS_CA_BUNDLE`. It replaces the public list too. |
| Node.js | `NODE_EXTRA_CA_CERTS`. It adds to the public list. |

If the same Python process also calls public addresses, give it a file with both: see the next part.

## A provider or gateway with a private certificate

Without this, each request gets HTTP 503, `Could not connect to the upstream provider`. The person gets the
certificate of the authority, as a PEM file, from whoever runs the gateway. It is not a secret.

**`CA_BUNDLE_FILE` replaces the public list** for the provider, the fallback provider, an MCP server and a name service.
If one of these has a public certificate, put both into one file. In the proxy's virtual environment:

```bash
cat company-ca.pem "$(python -m certifi)" > ca-bundle.pem
```

Test the file before you set it, with the gateway's own name:

```bash
python -c "import socket, ssl, sys; h, f = sys.argv[1:]; ssl.create_default_context(cafile=f).wrap_socket(socket.create_connection((h, 443), 5), server_hostname=h); print('ok')" \
  gateway.example.internal ca-bundle.pem
```

For another port, change `443`. Run it with the Python that runs the proxy. It gives the reason of a refusal:

| Message | What to do |
| :--- | :--- |
| `unable to get local issuer certificate` | The file has the wrong authority, or the gateway does not send its chain. |
| `Hostname mismatch` | Use the name that is in the certificate, also in `UPSTREAM_BASE_URL`. |
| `CA cert does not include key usage extension` | Python 3.13 and later refuse such an authority, and the image has 3.14. The person asks for a new certificate of the authority. |

**pip:** `CA_BUNDLE_FILE=/srv/llm-shield/ca-bundle.pem` in the proxy's settings.

**Docker Compose:**

```yaml
services:
  llm-shield:
    environment:
      CA_BUNDLE_FILE: /etc/llm-shield-ca/ca-bundle.pem
    volumes:
      - ./ca-bundle.pem:/etc/llm-shield-ca/ca-bundle.pem:ro
```

**Kubernetes:** after a yes, make a ConfigMap with
`kubectl -n <namespace> create configmap llm-shield-ca --from-file=ca-bundle.pem`. Add this to the values file. If it
has one of these lists already, add the entry to that list:

```yaml
extraEnv:
  - name: CA_BUNDLE_FILE
    value: /etc/llm-shield-ca/ca-bundle.pem
extraVolumes:
  - name: ca
    configMap:
      name: llm-shield-ca
extraVolumeMounts:
  - name: ca
    mountPath: /etc/llm-shield-ca
    readOnly: true
```

With `networkPolicy.enabled`, a gateway on a port other than 443 also needs a rule in
`networkPolicy.extraEgress`.

Restart the proxy after a change to the file. To check, send one request through the proxy, as in
[part 4](check-it-works.md#4-the-application-goes-through-the-proxy). Redis has a way of its own: see
[Redis](audit-ready.md#redis).

If the gateway asks the proxy for a certificate, set `OUTBOUND_CLIENT_CERT` and `OUTBOUND_CLIENT_KEY`, both. The key is
a secret: mount it from one.

## Never do this

- **Never set `INSECURE_SKIP_VERIFY`.** With it the proxy sends its provider key and the requests to whoever answers.
  Not for a test against a real gateway either. Find the reason with the command above.
- Do not switch the check off in a client: no `verify=False`, no `curl -k`, no `NODE_TLS_REJECT_UNAUTHORIZED=0`.
- Do not use the trial certificate for real callers.

More: [TLS](https://llmshieldproxy.com/docs/features/secure-infrastructure-service-mesh/tls-mtls-support) and the
[files that a pod can mount](https://llmshieldproxy.com/docs/deployment#files-and-disks).
