# Kubernetes Mutating Webhook

[⬅️ Back to Features Catalog](/docs/features-overview)

## What It Does
**This feature is `Experimental`.** See [Stability Tiers](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/STABILITY.md#experimental) and test it in your own cluster first.

The proxy includes a **Kubernetes Mutating Webhook** endpoint. When registered in a cluster, this webhook automatically injects the LLM-Shield-Proxy container as a sidecar into any Pod matching specific labels.

## How It Works
For teams managing hundreds of deployments, manually editing YAML manifests to add the proxy sidecar is error-prone. The admission webhook automates this.

1. **Admission Interception:** When a developer deploys a Pod, the Kubernetes API Server intercepts the request and sends the manifest to the proxy's webhook endpoint (`/v1/k8s/mutate`).
2. **Label Trigger:** The proxy checks if the Pod has the label `llm-shield.io/inject: "true"`.
3. **Sidecar Patch:** If the label is present (and the proxy isn't already there), the webhook returns a JSON Patch that appends the `llm-shield-proxy` container to the Pod specification.
4. **Result:** Kubernetes applies the patch and starts the Pod with both the application and the proxy sidecar running together.

```mermaid
flowchart TD
    A[Developer: kubectl apply] --> B(K8s API Server)
    B --> C(Proxy Webhook)
    C -->|Has label?| D[Append proxy sidecar patch]
    D --> E[Application and proxy containers start]
```

## Performance Profile
- **Overhead:** The API Server must wait for the webhook to respond before persisting the Pod, adding a few milliseconds to deployment times. It has no impact on application runtime traffic.

## Configuration Flags

| Environment Variable | Description |
| :--- | :--- |
| `ENABLE_K8S_WEBHOOK` | Serve `/v1/k8s/mutate`. Off by default; the Helm chart in `deploy/helm` sets it when `webhook.enabled` is true. |
| `K8S_SIDECAR_IMAGE` | The proxy container image digest to inject. |
| `K8S_SIDECAR_SECRET_NAME` | Secret each injected sidecar loads its environment from (`envFrom`): `VALID_VIRTUAL_KEYS` and a provider key. A pod's `llm-shield.io/keys-secret` annotation overrides it. |
| `K8S_WEBHOOK_AUTH_TOKEN` | Optional bearer token to authenticate incoming admission requests from the API Server. |

## Implementation Details & Edge Cases
* **No Automatic Routing:** The webhook *only* injects the proxy container. It does *not* automatically rewrite the application's environment variables (e.g., `OPENAI_BASE_URL`) or configure `iptables` rules. You must still configure your application to send traffic to `localhost:8000`.
* **Keys for the sidecar:** The injected container loads its keys from the Secret named by `K8S_SIDECAR_SECRET_NAME` or the pod's `llm-shield.io/keys-secret` annotation. With neither, it rejects every request with a 401, and the webhook logs a warning. The Secret must exist in the pod's namespace.
* **Idempotency:** If the Pod already contains a container named `llm-shield-proxy`, the webhook skips injection to prevent conflicts.

## FAQ

**Q: Do I have to use this webhook feature?**
A: No. You can run the proxy as one shared Deployment with the [Helm chart](/docs/deployment#kubernetes-helm), or add the proxy container to your own pod manifests by hand. The chart has no option for a sidecar without the webhook.

## Practical Effect
This feature automates the placement of the proxy sidecar across a large fleet of Kubernetes workloads based on a pod label.

## Related Tests
Tests: [`tests/test_k8s_webhook.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_k8s_webhook.py).
