# Kubernetes in production

Read this after the first install with [run-kubernetes.md](run-kubernetes.md) works. Each part stands alone: take only
what the person needs. All values go into the same `my-values.yaml`. Show the change, then run it after a yes:

```bash
helm upgrade llm-shield oci://ghcr.io/ninadphalak/charts/llm-shield-proxy --version X.Y.Z \
  -n <namespace> -f my-values.yaml --atomic --timeout 5m
```

Use the version that runs now, unless the change is an upgrade. `helm list -n <namespace>` shows it. If Argo CD, Flux or a
pipeline deploys the chart, change the values there and leave `helm` alone.

For most teams that is enough: two pods with Redis, the disruption budget that is on already, and the metrics.

## Two or more pods

**When:** a restart or a lost node must not stop the application. Do
[More than one pod](run-kubernetes.md#more-than-one-pod) first: Redis, `config.sharedStateCheck` on `refuse`, and one
`SHIELD_ENCRYPTION_KEY`. Redis is then needed for every request, so ask who keeps it running.

**Check:** the log of each pod says `Session store: Redis`. A new pod without the Redis setting stops and names `REDIS_URL`
in its log. The old pods go on serving.

To put the pods on different nodes, add this. Keep its label selector, or the rule counts no pods:

```yaml
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels:
        app.kubernetes.io/name: llm-shield-proxy
```

## Disruption budget

`podDisruptionBudget.enabled` is on by default. While nodes are drained, only one pod at a time is taken away. With one pod it
protects nothing: use two. **Check:** `kubectl -n <namespace> get pdb` shows 1 under `ALLOWED DISRUPTIONS`.

## Resources

The chart asks for 100m of processor and 128Mi of memory, and allows 500m and 256Mi. An idle pod uses about 80 to 100 MiB. Look
at the real use first, with `kubectl -n <namespace> top pod`. Raise `resources`:

- if a pod was `OOMKilled`, or the person sends large files, very long replies or a scan cache through it: more memory;
- if replies start late while the processor is at its limit: more processor, or more pods.

```yaml
resources:
  requests:
    cpu: 250m
    memory: 256Mi
  limits:
    cpu: "1"
    memory: 512Mi
```

## Autoscaler

**When:** the load changes a lot during the day. It needs Redis, as above, and a metrics server in the cluster.

```yaml
autoscaling:
  enabled: true
  minReplicas: 2
  maxReplicas: 6
```

- `replicaCount` does not count any more. The chart tells the proxy the largest number itself.
- It adds pods over 70% of the processor or 80% of the memory **that is requested**, not of the limit. An idle pod is
  already at about 65% of 128Mi. If pods are added without load, raise the memory request.
- It removes one pod a minute, after 5 quiet minutes, so that open replies can finish.
- Turn it on in a quiet hour. The Deployment then no longer names a number of pods. Kubernetes starts from one pod, and
  the autoscaler brings it to `autoscaling.minReplicas` within a short time.

**Check:** `kubectl -n <namespace> get hpa` shows percentages under `TARGETS`. `<unknown>` means that there is no metrics
server, or that it has no numbers yet.

## Network policy

**When:** only some namespaces may call the proxy, or the proxy may call only some addresses. The cluster's network must
enforce policies. If it does not, the policy exists and does nothing.

```yaml
networkPolicy:
  enabled: true
  # The label of the namespaces that may call the proxy. Without it, every pod in the cluster may.
  ingressNamespaceSelector:
    kubernetes.io/metadata.name: <application namespace>
  extraIngress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: <monitoring namespace>
      ports:
        - port: http
```

- Each further namespace that calls the proxy, also the proxy's own one and that of an Ingress, needs an entry of its own
  in `networkPolicy.extraIngress`, like the one for monitoring. Leave out the entries that nobody needs.
- The proxy may then call port 443 and 6379 at every address, and DNS. `networkPolicy.egressCIDRs` makes that narrower.
  Provider addresses change, so do this only for a gateway with a fixed address.
- Another port, such as a gateway in the cluster, a name service or Redis on 6380, needs a rule in
  `networkPolicy.extraEgress`. **It is the port of the pod, not of its Service.** Without the rule, calls to the provider get
  HTTP 503:

```yaml
networkPolicy:
  extraEgress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: <gateway namespace>
      ports:
        - port: 8080
          protocol: TCP
```

**Check** both ways. After a yes, ask from a pod of the application's namespace, and from one that must be refused:

```bash
kubectl -n <other namespace> run shield-check --rm -i --restart=Never --image=ghcr.io/ninadphalak/llm-shield-proxy:vX.Y.Z \
  --command -- python -c "import urllib.request as u; print(u.urlopen('http://llm-shield-llm-shield-proxy.<namespace>.svc:8000/readyz', timeout=5).status)"
```

`200` means that it gets through. An error means refused. If both get through, the network does not enforce policies: tell
the person. Then send one real message, as in [part 4](check-it-works.md#4-the-application-goes-through-the-proxy).

## Metrics and alerts

**When:** the cluster has the Prometheus Operator. Look first, because without it the upgrade fails with `no matches for kind`:

```bash
kubectl get crd servicemonitors.monitoring.coreos.com prometheusrules.monitoring.coreos.com
```

First the person puts a `METRICS_BEARER_TOKEN` into the Secret, as in [audit-ready.md](audit-ready.md#kubernetes). Then:

```yaml
prometheus:
  serviceMonitor:
    enabled: true
    # The label that the cluster's Prometheus looks for. Ask, or read its serviceMonitorSelector.
    labels:
      release: prometheus
    bearerTokenSecret:
      name: llm-shield-keys
      key: METRICS_BEARER_TOKEN
  prometheusRule:
    enabled: true
```

- The three alerts are: over 2% of requests with HTTP 503, the slowest 1% over 2 seconds, and Vault keys that are not
  refreshed. HTTP 503 can also mean that the provider or Redis is down. Ask the person who gets the alerts.
- The labels under `prometheus.serviceMonitor.labels` are not added to the alert rules. If Prometheus does not show
  the rules, its rule selector does not match them.

**Check:** the proxy is `UP` among the targets of Prometheus.

What else to watch: restarts of the pods, `audit_events_dropped_total` above 0, and in the log
`PROVIDER_FAILOVER_TRIGGERED` ([failover.md](failover.md#notice-it-when-it-happens)). More in
[operations](https://llmshieldproxy.com/docs/operations#1-prometheus-alerting-rules).

## Keys from a secret store

**When:** the company keeps its keys in AWS, Google, Azure or Vault, and the cluster has the External Secrets Operator.
Ask for the name of the store and the path of each key, never for a value.

```yaml
externalSecret:
  enabled: true
  secretStoreRef:
    name: <store>
    kind: ClusterSecretStore
  data:
    - secretKey: VALID_VIRTUAL_KEYS
      remoteRef:
        key: <path in the store>
        property: VALID_VIRTUAL_KEYS
    - secretKey: OPENAI_API_KEY
      remoteRef:
        key: <path in the store>
        property: OPENAI_API_KEY
```

- The operator writes a Secret, and the chart hands it to the proxy. Take `llm-shield-keys` out of `envFrom` once all its
  keys are in the store. Names set elsewhere, such as in
  `prometheus.serviceMonitor.bearerTokenSecret`, must then change too.
- **Check:** `kubectl -n <namespace> get externalsecret` says that it is ready, and the start-up log says
  `Client keys accepted:` with the right number.
- After a key changes in the store, the Secret follows within `externalSecret.refreshInterval`, one hour by default. The pods
  still have the old key: restart them, see [Later](run-kubernetes.md#later).
- With the Vault Agent Injector use `vaultAgent.enabled`, `vaultAgent.role` and `vaultAgent.secretPath` instead.

## Upgrade and roll back

1. Read the [upgrade notes](https://llmshieldproxy.com/docs/upgrading) for each version in between.
2. Try the version in a test namespace or cluster, with the same values file.
3. After a yes, run the command at the top with the new version. New pods start before old ones stop, and open replies may
   finish. Leave `terminationGracePeriodSeconds` above `DRAIN_TIMEOUT_SECONDS`.
4. Check the pods and the version in `/readyz`, then do parts 3 and 4 of [check-it-works.md](check-it-works.md).

Keep `--atomic`. With Helm 4 the option is `--rollback-on-failure`. If the new pods do not start, Helm goes back by itself. Without it, Helm says `deployed` although the new pod
fails, and the old pods go on serving. Do not use `--reuse-values`: it can miss new values of the chart.

To go back by hand, after a yes:

```bash
helm history llm-shield -n <namespace>
helm rollback llm-shield <revision> -n <namespace> --wait
```

This brings back the chart, the version and the values. It does not bring back a Secret, Redis or a file that changed. Put the
old values file back too, or the next upgrade repeats the fault.
