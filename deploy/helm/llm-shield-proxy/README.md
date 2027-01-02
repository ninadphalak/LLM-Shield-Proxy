# LLM-Shield-Proxy Helm chart

LLM-Shield-Proxy sits between your applications and an LLM provider. It replaces the personal data
and secrets it detects in a request before the provider sees them, and puts the values back in the
reply. Detection is not complete. Read the
[known limits](https://llmshieldproxy.com/docs/limitations) before you rely on it.

## What the chart installs

With default values:

- a Deployment with one pod
- a ClusterIP Service on port 8000
- a ServiceAccount, without a mounted API token
- a PodDisruptionBudget

The pod runs as a non-root user with a read-only root file system.

You can turn on a HorizontalPodAutoscaler, a NetworkPolicy, a ServiceMonitor, a PrometheusRule, an
ExternalSecret, Vault Agent annotations and a mutating webhook that adds the proxy to other pods.
The chart does not install Redis.

## Prerequisites

- A Kubernetes cluster and Helm 3. Our CI installs the chart with Helm 3.16 on Kubernetes 1.37.
- A key from your LLM provider.
- Network access from the cluster to `ghcr.io` and to your provider.

Some optional features need more: the Prometheus Operator (ServiceMonitor, PrometheusRule), the
External Secrets Operator, the Vault Agent Injector, cert-manager, or a metrics server (autoscaler).

## Install

### 1. Create a Secret with your keys

The proxy needs a client key and a provider key. Your applications send the client key. The proxy
replaces it with the provider key.

```bash
kubectl create secret generic llm-shield-keys \
  --from-literal=VALID_VIRTUAL_KEYS='<client key>' \
  --from-literal=OPENAI_API_KEY='<provider key>'
```

You can generate a client key with
`python -c "import secrets; print(secrets.token_urlsafe(32))"`.

One proxy serves OpenAI, Anthropic and Gemini: add `ANTHROPIC_API_KEY` or `GEMINI_API_KEY` to the same Secret,
and the path a client calls decides the provider (1.16.0 or later). With only an OpenAI key, a request for Claude or Gemini gets
HTTP 400 that names the key to set. For DeepSeek use `DEEPSEEK_API_KEY`, and for any other address `UPSTREAM_API_KEY`.

An encryption key, `SHIELD_ENCRYPTION_KEY`, is not needed for a first install. Add it to the same
Secret if you use the `STATELESS_CRYPTO` masking mode, if you want stream digest receipts, or if
several replicas must give the same value the same stand-in. Generate it with
`python -c "import secrets; print(secrets.token_hex(32))"`.

With Redis, add `STORED_VALUES_ENCRYPTION_KEYS` to the Secret too (from 1.18.0) to
[encrypt the real values that the proxy stores there](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/stateless-redis-ttl-vault#encrypt-the-stored-values).
It is another key, generated in the same way.

### 2. Write your values

Save this as `my-values.yaml`:

```yaml
envFrom:
  - secretRef:
      name: llm-shield-keys
```

Nothing else is needed for OpenAI, Anthropic and Gemini. To send every request to one other address, such as a
company gateway, add:

```yaml
extraEnv:
  - name: UPSTREAM_BASE_URL
    value: https://llm.example.com
```

To serve another provider next to them under `/<name>/v1` (1.16.0 or later), take its key from a Secret:

```yaml
extraEnv:
  - name: EXTRA_PROVIDERS
    value: "openrouter=https://openrouter.ai/api/v1 OPENROUTER_API_KEY"
  - name: OPENROUTER_API_KEY
    valueFrom:
      secretKeyRef:
        name: openrouter
        key: api-key
```

A provider on a port other than 443, such as a model server in the cluster, also needs a rule in
`networkPolicy.extraEgress`.

### 3. Install the chart

From a copy of the source:

```bash
git clone https://github.com/ninadphalak/LLM-Shield-Proxy.git
cd LLM-Shield-Proxy
helm install llm-shield deploy/helm/llm-shield-proxy -f my-values.yaml
```

Releases from 1.13.0 also publish the chart to GHCR, so you can install it without a copy of the
source. Replace `X.Y.Z` with the release you want:

```bash
helm install llm-shield oci://ghcr.io/ninadphalak/charts/llm-shield-proxy --version X.Y.Z -f my-values.yaml
```

The image tag is `v` followed by the chart's `appVersion`, unless you set `image.tag` or
`image.digest`. The chart in the source can have settings that need a newer image than its
`appVersion`. They are marked in the table below.

## Check the install

The commands below assume the release name `llm-shield`. The Deployment and the Service are then
named `llm-shield-llm-shield-proxy`.

```bash
kubectl rollout status deployment/llm-shield-llm-shield-proxy
kubectl port-forward svc/llm-shield-llm-shield-proxy 8000:8000
```

In a second terminal:

```bash
curl -s localhost:8000/readyz
```

`/readyz` answers 200 when the pod can serve. `/livez` and `/healthz` answer while the process runs.
These checks do not call your provider. The chart has no `helm test` hook.

Applications in the cluster use this base URL, with the client key as the API key:

```text
http://llm-shield-llm-shield-proxy.<namespace>.svc:8000/v1
```

## A profile of your own

A profile file starts from a built-in profile and changes some settings. The
[deployment guide](https://llmshieldproxy.com/docs/deployment#a-profile-of-your-own) lists what it can hold. It
needs proxy 1.16.0 or later. This `team.env` also reads PDF and Word files. The image has the PDF reader.

```bash
printf 'SHIELD_PROFILE=strict\nDOCUMENT_SCAN=redact\n' > team.env
kubectl create configmap llm-shield-profile --from-file=team.env
```

```yaml
config:
  profile: /etc/llm-shield-profile/team.env
extraVolumes:
  - name: profile
    configMap: {name: llm-shield-profile}
extraVolumeMounts:
  - name: profile
    mountPath: /etc/llm-shield-profile
    readOnly: true
```

Restart the pods after you change the ConfigMap.

## Main values

[`values.yaml`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/deploy/helm/llm-shield-proxy/values.yaml)
lists every value with comments.

| Value | Default | What it does |
| :--- | :--- | :--- |
| `replicaCount` | `1` | Number of pods. Not used when the autoscaler is on. |
| `image.repository` | `ghcr.io/ninadphalak/llm-shield-proxy` | Image to run. |
| `image.tag` | `""` | Image tag. Empty means `v<appVersion>`. |
| `image.digest` | `""` | Image digest. When set, it is used instead of the tag. |
| `envFrom` | `[]` | Secrets or ConfigMaps loaded as environment variables. |
| `extraEnv` | `[]` | Any other proxy setting, as `name` and `value` entries. |
| `service.type` | `ClusterIP` | Service type. |
| `service.httpPort` | `8000` | Port of the Service. The proxy listens on 8000 in the pod. |
| `resources.requests` | `cpu: 100m`, `memory: 128Mi` | Resources reserved for the pod. |
| `resources.limits` | `cpu: 500m`, `memory: 256Mi` | Resource limits of the pod. Without Redis, each worker process may use up to 44 MiB of this memory to keep values for [follow-up turns](https://llmshieldproxy.com/docs/features/data-protection-pii-redaction/stateless-redis-ttl-vault#follow-up-turns-without-a-session-id). |
| `extraVolumes` | `[]` | Extra volumes, for example a policies file or an audit disk. |
| `extraVolumeMounts` | `[]` | Where the extra volumes are mounted. |
| `config.redisUrl` | `""` | `REDIS_URL` shared by all replicas. Stored in plain text in the pod spec. |
| `config.redisUrlSecret.name` | `""` | Secret that holds `REDIS_URL`. Use it for a URL with a password. |
| `config.redisUrlSecret.key` | `REDIS_URL` | Key in that Secret. |
| `config.sharedStateCheck` | `warn` | With more than one expected replica and no Redis, `warn` logs a warning and `refuse` stops the pod. Needs proxy 1.13.0 or later. |
| `config.profile` | `""` | `SHIELD_PROFILE`: `strict`, `balanced`, `permissive` or the path of a mounted [profile file](#a-profile-of-your-own). Empty means `balanced`, the defaults. Needs proxy 1.16.0 or later. An older version ignores it. |
| `config.expectedReplicas` | `""` | Most pods that can run. Empty means `replicaCount`, or `autoscaling.maxReplicas` with the autoscaler. Needs proxy 1.13.0 or later. |
| `config.auditLogFormat` | `RFC6902_DIFF` | `AUDIT_LOG_FORMAT`: `RFC6902_DIFF` or `STANDARD`. The proxy's own records are the same with both. |
| `config.fipsStrictMode` | `"true"` | `FIPS_STRICT_MODE`: stop the start if the cryptographic self-test fails. This is not a FIPS validation. |
| `autoscaling.enabled` | `false` | Create a HorizontalPodAutoscaler. |
| `autoscaling.minReplicas` | `2` | Fewest pods with the autoscaler. |
| `autoscaling.maxReplicas` | `10` | Most pods with the autoscaler. |
| `podDisruptionBudget.enabled` | `true` | Create a PodDisruptionBudget. |
| `extProc.enabled` | `true` | Envoy `ext_proc` listener on a Unix socket in the pod. Set `false` if no Envoy uses the proxy. |
| `networkPolicy.enabled` | `false` | Create a NetworkPolicy. Check its egress rules against your provider and Redis. |
| `prometheus.serviceMonitor.enabled` | `false` | Create a ServiceMonitor for `/metrics`. |
| `prometheus.prometheusRule.enabled` | `false` | Create alert rules. |
| `externalSecret.enabled` | `false` | Sync the keys with the External Secrets Operator. Needs a secret store and the keys to read. |
| `vaultAgent.enabled` | `false` | Get the keys through the Vault Agent Injector. |
| `webhook.enabled` | `false` | Serve a webhook that adds the proxy to labelled pods. The proxy then serves HTTPS. |
| `aws.bedrockAuth` | `api_key` | `sigv4` signs Amazon Bedrock requests with the pod's AWS role. `sigv4` needs proxy 1.13.0 or later. |
| `aws.roleArn` | `""` | IAM role for the ServiceAccount (IRSA). |

With more than one replica, give all pods one Redis. Without it each pod keeps its own session data
and rate limits. See
[More than one replica](https://llmshieldproxy.com/docs/deployment#more-than-one-replica).

## Upgrade

From a copy of the source:

```bash
git pull
helm upgrade llm-shield deploy/helm/llm-shield-proxy -f my-values.yaml
```

From GHCR:

```bash
helm upgrade llm-shield oci://ghcr.io/ninadphalak/charts/llm-shield-proxy --version X.Y.Z -f my-values.yaml
```

Read the [upgrade notes](https://llmshieldproxy.com/docs/upgrading) first. If you change a key in
the Secret, restart the pods:

```bash
kubectl rollout restart deployment/llm-shield-llm-shield-proxy
```

## Uninstall

```bash
helm uninstall llm-shield
```

Secrets and volume claims that you created yourself stay. Delete the keys Secret if you no longer
need it:

```bash
kubectl delete secret llm-shield-keys
```

## More

- [Deployment guide](https://llmshieldproxy.com/docs/deployment#kubernetes-helm)
- [Known limits](https://llmshieldproxy.com/docs/limitations)
- [Issues](https://github.com/ninadphalak/LLM-Shield-Proxy/issues)

The chart and the proxy use the Apache 2.0 licence.
