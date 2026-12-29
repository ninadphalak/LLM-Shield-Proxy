# Run it in Kubernetes

Use the project's Helm chart. It needs Helm 3 and network access from the cluster to `ghcr.io` and to
the provider. To run the proxy inside the application's own pod instead, read
[run-sidecar.md](run-sidecar.md). With default values the chart installs one pod, a ClusterIP Service on port
8000, a ServiceAccount and a PodDisruptionBudget. It does not install Redis.

Reading the cluster is fine. Do not change it before the person has seen the values file and the exact
command, and said yes.

## 1. Agree on the cluster and the namespace

```bash
kubectl config current-context
kubectl get namespaces
helm list --all-namespaces
```

Ask the person to confirm the context and the namespace. Use the application's namespace unless they
want another. Replace `<namespace>` below.

## 2. The person creates the Secret

You do not handle the values. Give the person this command:

```bash
kubectl -n <namespace> create secret generic llm-shield-keys \
  --from-literal=VALID_VIRTUAL_KEYS='<client key>' \
  --from-literal=OPENAI_API_KEY='<provider key>'
```

The name of the provider key depends on the provider:
see [choose-settings.md](choose-settings.md#provider). With the LiteLLM guardrail, leave the provider key
out of this Secret: LiteLLM keeps it.

If the cluster gets its secrets from the External Secrets Operator or the Vault Agent Injector, use
`externalSecret.enabled` or `vaultAgent.enabled` instead. The comments in
[`values.yaml`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/deploy/helm/llm-shield-proxy/values.yaml)
say what each needs.

## 3. Write the values file

Save it as `my-values.yaml`, or where the project keeps its Helm values. Show it to the person. It
holds no key. Do not save it in a folder that is deployed with `kubectl apply -f`: it is not a manifest, and
that command would fail on it.

```yaml
envFrom:
  - secretRef:
      name: llm-shield-keys

# No Envoy uses this proxy.
extProc:
  enabled: false

# Only for the other settings of the plan. This one adds a named provider (1.16.0 or later).
# Anthropic and Gemini need only their key in the Secret, and no address.
extraEnv:
  - name: EXTRA_PROVIDERS
    value: "openrouter=https://openrouter.ai/api/v1 OPENROUTER_API_KEY"
```

- The key of a named provider, here `OPENROUTER_API_KEY`, goes in the same Secret. A provider on another port
  than 443, such as a model server, also needs a rule in `networkPolicy.extraEgress`.
- Leave `extraEnv` out if nothing needs it. Do not set `PORT` there: the proxy listens on 8000 in the
  pod. The Service's port is `service.httpPort`.
- Put a value that `extraEnv` holds in quotes if it is `true`, `false` or a number.
- For a profile other than `balanced`, set `config.profile`. This needs chart version 1.16.0 or later. An older
  chart ignores it without a message: put the single settings from
  [choose-settings.md](choose-settings.md#from-a-need-to-a-setting) in `extraEnv` instead.
- Leave `resources` as the chart sets it.
- An empty `image.tag` means the version that belongs to the chart. Leave it empty.

### More than one pod

All pods need one Redis, and the chart does not install it. If the project has none, ask the person: a
managed Redis, or a small one in the same namespace. The person creates a Secret for its URL. For a Redis in
the cluster without TLS the URL is `redis://:<password>@<service>.<namespace>.svc:6379/0`. With TLS:

```bash
kubectl -n <namespace> create secret generic llm-shield-redis \
  --from-literal=REDIS_URL='rediss://:<token>@<host>:6379/0'
```

Add to the values file:

```yaml
replicaCount: 2
config:
  redisUrlSecret:
    name: llm-shield-redis
  sharedStateCheck: refuse
```

With `config.sharedStateCheck` on `refuse`, a pod without Redis stops at the start. The person also adds
`SHIELD_ENCRYPTION_KEY` to the first Secret, so that all pods give the same value the same stand-in:

```bash
kubectl -n <namespace> patch secret llm-shield-keys \
  -p '{"stringData": {"SHIELD_ENCRYPTION_KEY": "<encryption key>"}}'
```

How to make the key is in [choose-settings.md](choose-settings.md#from-a-need-to-a-setting). Pods that already
run need a restart, see [Later](#later). Read
[More than one replica](https://llmshieldproxy.com/docs/deployment#more-than-one-replica).

For an autoscaler, which also needs the Redis above, see [kubernetes-production.md](kubernetes-production.md#autoscaler).

## 4. Install

Show the exact command. Run it only after a yes. Replace `X.Y.Z` with a version from the
[releases page](https://github.com/ninadphalak/LLM-Shield-Proxy/releases), without the `v`:

```bash
helm install llm-shield oci://ghcr.io/ninadphalak/charts/llm-shield-proxy --version X.Y.Z \
  -n <namespace> -f my-values.yaml
```

To see first what it would create, run the same command with `helm template` in place of
`helm install`.

If the project deploys with Argo CD, Flux or a pipeline, add the chart and the values file there
instead, and let that tool install it.

## 5. Check the pod

```bash
kubectl -n <namespace> rollout status deployment/llm-shield-llm-shield-proxy --timeout=180s
kubectl -n <namespace> get pods -l app.kubernetes.io/name=llm-shield-proxy --sort-by=.metadata.creationTimestamp
kubectl -n <namespace> logs <new pod>
```

The newest pod is the last in the list. Name it: during an upgrade or a restart, `logs deployment/...` can show
the old pod. The Deployment's name belongs to the release name `llm-shield`. Read the start-up summary in the log as described
at the end of [run-local.md](run-local.md#after-the-start).

## 6. Address for the applications

```text
http://llm-shield-llm-shield-proxy.<namespace>.svc:8000/v1
```

Leave out `/v1` for the Anthropic SDK. First do parts 1 to 3 of [check-it-works.md](check-it-works.md). When
they pass, go on with [wire-clients.md](wire-clients.md). Each application
gets the client key from a Secret of its own, not from `llm-shield-keys`, which can hold the provider
key. The person creates it in the application's namespace:

```bash
kubectl -n <application namespace> create secret generic llm-shield-client \
  --from-literal=SHIELD_CLIENT_KEY='<client key>'
```

Show the change to the application's manifest that reads this Secret into its environment. There is an example
in [wire-clients.md](wire-clients.md).

## Later

- For production, read [kubernetes-production.md](kubernetes-production.md): spreading the pods, resources, a network
  policy, alerts, keys from a secret store, upgrades and going back.
- Upgrade: read the [upgrade notes](https://llmshieldproxy.com/docs/upgrading), then run the install
  command with `helm upgrade` and the new version.
- After a change to a key in the Secret, restart the pods:
  `kubectl -n <namespace> rollout restart deployment/llm-shield-llm-shield-proxy`.
- Remove: `helm uninstall llm-shield -n <namespace>`. The Secrets stay.
- Files, disks and all other values are in the
  [chart README](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/deploy/helm/llm-shield-proxy/README.md)
  and the [deployment guide](https://llmshieldproxy.com/docs/deployment#kubernetes-helm).
