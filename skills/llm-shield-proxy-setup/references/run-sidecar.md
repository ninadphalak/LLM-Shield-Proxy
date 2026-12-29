# Run it as a sidecar in Kubernetes

The proxy runs as a second container in the application's own pod. The application calls `127.0.0.1`. You
add the container to the pod spec yourself, so this needs no Helm.

Reading the cluster is fine. Before you change the manifest or the cluster, show the person the whole change
to the pod spec and wait for a yes.

## When it fits

| A sidecar fits | The [shared Deployment](run-kubernetes.md) fits better |
| :--- | :--- |
| One application calls the model. | Several applications call it, or the application has many pods. |
| Nothing outside the pod may reach the proxy, and text that is not yet redacted must not cross the network. | One place for the settings, the logs and the metrics. |
| It is a Job that calls the model. | An audit: the steps for files and disks in [audit-ready.md](audit-ready.md) are for the chart. |

Tell the person what a sidecar costs:

- Each pod runs its own proxy and pays its memory. The proxy asks for 128 MiB for each pod.
- The provider key is in a Secret in the application's namespace. With the shared Deployment it can stay in
  another one.
- The stand-ins are in the memory of that one pod. A conversation that can move to another pod needs
  [Redis](#more-than-one-pod).

## 1. Check the cluster

```bash
kubectl config current-context
kubectl version
kubectl get nodes
```

Ask the person to confirm the context and the namespace. The server and every node must be version 1.29 or
later. An older one can treat the proxy as a step that must end first, and the application then never starts.
There, use [run-kubernetes.md](run-kubernetes.md).

Find the ports that the other containers of the pod use. All containers of a pod share them. If 8000 is taken,
choose a free one and change it in every place below.

## 2. The person creates the Secrets

You do not handle the values. The person creates `llm-shield-keys` with the command in
[run-kubernetes.md](run-kubernetes.md#2-the-person-creates-the-secret), and `llm-shield-client` with the
command in [the part on addresses](run-kubernetes.md#6-address-for-the-applications). Both go in the
application's namespace. Only the proxy's container reads `llm-shield-keys`.
The name of the provider key in it depends on the provider: see [choose-settings.md](choose-settings.md#provider).

## 3. Add the proxy to the pod spec

Make the change where the project keeps the application's manifest: a YAML file, a Kustomize patch or the
application's own chart. Replace `X.Y.Z` with a version from the
[releases page](https://github.com/ninadphalak/LLM-Shield-Proxy/releases). For a Deployment:

```yaml
spec:
  template:
    spec:
      initContainers:
        - name: llm-shield
          image: ghcr.io/ninadphalak/llm-shield-proxy:vX.Y.Z
          # Makes it a sidecar: it starts before the application and keeps running.
          restartPolicy: Always
          # Only containers of this pod can reach it.
          args: ["--host", "127.0.0.1", "--port", "8000"]
          envFrom:
            - secretRef:
                name: llm-shield-keys
          env:
            # No Envoy uses this proxy.
            - name: ENABLE_EXT_PROC
              value: "false"
          startupProbe:
            exec:
              command: ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/livez', timeout=3)"]
            periodSeconds: 5
            timeoutSeconds: 5
            failureThreshold: 30
          readinessProbe:
            exec:
              command: ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=3)"]
            periodSeconds: 10
            timeoutSeconds: 5
          livenessProbe:
            exec:
              command: ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/livez', timeout=3)"]
            periodSeconds: 20
            timeoutSeconds: 5
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 256Mi
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            runAsUser: 10001
            runAsGroup: 10001
            capabilities:
              drop: ["ALL"]
            seccompProfile:
              type: RuntimeDefault
          volumeMounts:
            - name: llm-shield-tmp
              mountPath: /tmp
      volumes:
        - name: llm-shield-tmp
          emptyDir:
            sizeLimit: 64Mi
```

- **Keep what is there.** If the pod spec has `initContainers` or `volumes` already, add to those lists.
- **The start order matters.** A call before the proxy is ready is refused. Under `initContainers` with
  `restartPolicy: Always`, Kubernetes starts the application only after the `startupProbe` has passed. An init
  container that calls the model itself must come after `llm-shield` in the list. See
  [sidecar containers](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/).
- **Keep the probes as commands.** An `httpGet` probe calls the pod's own address, and the proxy does not
  listen there.
- **The pod is ready only when the proxy is.** While the `readinessProbe` fails, the pod gets no traffic from
  its Service.
- **Other settings** go in `env` as `name` and `value`. Put `true`, `false` and numbers in quotes. For
  Anthropic or Gemini, put its key in the Secret and set no address (1.16.0 or later). For another provider see
  [choose-settings.md](choose-settings.md#provider).

### More than one pod

If a conversation can move to another pod, all pods need one Redis. The person creates the Secret
`llm-shield-redis` and adds `SHIELD_ENCRYPTION_KEY` to `llm-shield-keys`, both as in
[run-kubernetes.md](run-kubernetes.md#more-than-one-pod). Add to `env` of the `llm-shield` container:

```yaml
- name: REDIS_URL
  valueFrom:
    secretKeyRef:
      name: llm-shield-redis
      key: REDIS_URL
- name: EXPECTED_REPLICAS
  value: "<the most pods that can run>"
- name: SHARED_STATE_CHECK
  value: refuse
```

While Redis cannot be reached, the proxy is not ready, so the whole pod is not ready.

## 4. Start it and check

Deploy the change the way the project does it, after a yes. The application still calls its provider as before.

```bash
kubectl -n <namespace> rollout status deployment/<application> --timeout=180s
kubectl -n <namespace> get pods --sort-by=.metadata.creationTimestamp
kubectl -n <namespace> logs <new pod> -c llm-shield
```

The newest pod is the last in the list. Name it, as `logs deployment/<application>` can show the old pod. If the
new pod does not start, its log says why, and the old pod keeps running.

Read the start-up summary as described in [run-local.md](run-local.md#after-the-start). `Listen address:` must
start with `http://127.0.0.1`.

Then do the checks of [check-it-works.md](check-it-works.md) in the pod, with invented data. These commands take
the place of the ones there. First the program, and one text with the running settings:

```bash
kubectl -n <namespace> exec <new pod> -c llm-shield -- llm-shield-proxy demo
kubectl -n <namespace> exec <new pod> -c llm-shield -- \
  llm-shield-proxy redact "Email sarah@example.com about card 4111 1111 1111 1111."
```

Then the leak check. It starts a second, trial copy of the proxy in the same container for a few seconds, and
stops it at the end. It calls no real model. The first three settings in the command keep its test records
out of the real audit log and telemetry collector. Ports 8009 and 8765 must be free in the pod. Run it now, before the
application uses the proxy: both copies share the container's memory.

```bash
kubectl -n <namespace> exec <new pod> -c llm-shield -- sh -c '
AUDIT_DURABILITY=best_effort AUDIT_DURABLE_PATH= TELEMETRY_ENABLED=false \
  UPSTREAM_BASE_URL=http://127.0.0.1:8765 UPSTREAM_API_KEY=unused VALID_VIRTUAL_KEYS=sk-demo \
  llm-shield-proxy --host 127.0.0.1 --port 8009 >/dev/null 2>&1 &
pii-leak-benchmark selfcheck --wait 60 --target-base-url http://127.0.0.1:8009/v1 --target-api-key sk-demo
result=$?; kill $!; exit $result'
```

Expect `CLEAN`. If a check fails, stop here.

## 5. Point the application at it

Show this second change to the manifest too, and wait for a yes. It goes in the application's own container:

```yaml
- name: OPENAI_BASE_URL
  value: http://127.0.0.1:8000/v1
- name: OPENAI_API_KEY
  valueFrom:
    secretKeyRef:
      name: llm-shield-client
      key: SHIELD_CLIENT_KEY
```

These replace the old address and the provider key. If the application reads a whole Secret or
ConfigMap through `envFrom`, these lines win over the names in it. The person then takes the provider key out of
that Secret, so that the application no longer gets it. For another client, see
[wire-clients.md](wire-clients.md).

After the deploy, do part 4 of [check-it-works.md](check-it-works.md#4-the-application-goes-through-the-proxy). The
log line is in the pod that served the request. This reads one pod:

```bash
kubectl -n <namespace> logs <pod> -c llm-shield | grep -o '"entity_breakdown": {[^}]*}'
```

## Later

- Upgrade: read the [upgrade notes](https://llmshieldproxy.com/docs/upgrading), change the image's version and
  deploy. This restarts the application's pods.
- After a change to a key in a Secret: `kubectl -n <namespace> rollout restart deployment/<application>`.
- Remove: put the old address and key back in the application's container, and take out the `llm-shield`
  container and its volume. The Secrets stay.
- A webhook that adds the sidecar to labelled pods is experimental. Read
  [its page](https://llmshieldproxy.com/docs/features/secure-infrastructure-service-mesh/zero-dependency-kubernetes-mutating-webhook)
  if the person asks for it.
