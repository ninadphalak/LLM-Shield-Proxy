# HANDOFF: feat/enterprise-deployment-kits (PR #3 of the enterprise launch)

This branch adds production deployment kits for LLM-Shield-Proxy 1.12.0: a hardened
Helm chart, a minimal AWS ECS Fargate Terraform module, and copy-paste integration
configs for LiteLLM, Open WebUI and LangChain. It changes no Python code.

Everything below was written against what the code actually exposes:

| Fact the kits rely on | Where it comes from |
| --- | --- |
| Port 8000, entrypoint `llm-shield-proxy`, user/group 10001 | `Dockerfile` |
| `/livez` (= `/healthz`, `/health`), `/readyz` (503 while draining) | `llm_shield_proxy/api/health.py` |
| `/metrics`, optional `METRICS_BEARER_TOKEN` | `llm_shield_proxy/api/main.py` |
| `VALID_VIRTUAL_KEYS`, `OPENAI_API_KEY`, `UPSTREAM_API_KEY`, `UPSTREAM_BASE_URL`, `OVERRIDE_CLIENT_AUTH`, `UPSTREAM_KEY_HEADER`, `ENABLE_EXT_PROC`, `REDIS_URL`, `DRAIN_TIMEOUT_SECONDS` (25 s), Vault settings | `llm_shield_proxy/core/config.py`, `.env.example` |
| Session header `X-Session-ID` | request handling in `llm_shield_proxy/` |

## Files

### Helm chart: `deploy/helm/llm-shield-proxy/` (extended, chart version 1.0.0 -> 1.1.0)

| File | Change |
| --- | --- |
| `Chart.yaml` | Version 1.1.0, keywords, home and sources. |
| `values.yaml` | New: `image.digest` (tag now defaults to appVersion instead of `latest`), `imagePullSecrets`, `serviceAccount`, `podAnnotations`/`podLabels`, `externalSecret`, `vaultAgent`, `autoscaling` (HPA v2 with slow scale-down), pod `seccompProfile: RuntimeDefault`, container `readOnlyRootFilesystem: true`, `probes` (startup/readiness/liveness), `terminationGracePeriodSeconds: 45`, scheduling (`nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints`), `prometheus.serviceMonitor`, `networkPolicy`. Existing keys unchanged. |
| `templates/_helpers.tpl` | New helpers: `serviceAccountName`, `image` (digest wins over tag), `externalSecretTarget`. |
| `templates/deployment.yaml` | Common labels; `replicas` omitted when HPA is on; ServiceAccount + `automountServiceAccountToken` (on only for webhook/Vault Agent or when asked); Vault Agent Injector annotations that render `/vault/secrets/keys.env` and a wrapper command that sources it; ExternalSecret target appended to `envFrom`; configurable startup/readiness/liveness probes (paths keep `/readyz` and `/livez` as defaults); `/tmp` emptyDir for the read-only root; scheduling fields. |
| `templates/hpa.yaml` | New. `autoscaling/v2` HPA on CPU and memory with `behavior`. |
| `templates/serviceaccount.yaml` | New. Annotatable for IRSA / Workload Identity. |
| `templates/externalsecret.yaml` | New. External Secrets Operator `ExternalSecret` (`data` or `dataFrom`); fails the render with a clear message if the store or data is missing. |
| `templates/servicemonitor.yaml` | New. Prometheus Operator ServiceMonitor for `/metrics`, with optional bearer token from a Secret. |
| `templates/networkpolicy.yaml` | New, off by default. Ingress on http/grpc (optionally by namespace), egress DNS + 443 + 6379. |
| `templates/NOTES.txt` | New. In-cluster base URL, readiness check, warnings for no keys and a single replica. |

### Terraform: `deploy/terraform/aws-ecs/` (new)

| File | Purpose |
| --- | --- |
| `versions.tf` | Terraform >= 1.5, AWS provider >= 5.40. |
| `variables.tf` | Inputs; `secrets` must contain `VALID_VIRTUAL_KEYS` (validated). |
| `main.tf` | CloudWatch log group, execution role scoped to the listed secrets (+KMS), empty task role, ALB/task security groups, internal ALB (HTTPS with an ACM cert, 300 s idle timeout, `/readyz` health check), ECS cluster with Container Insights, Fargate task (user 10001, read-only root, `/tmp` volume, caps dropped, `/livez` container health check, `ENABLE_EXT_PROC=false`), service with circuit-breaker rollback, CPU target-tracking auto scaling. |
| `outputs.tf` | `base_url`, ALB DNS, security group IDs, task role, cluster/service/log group names. |
| `README.md` | Usage, inputs, known limits. |
| `examples/openai/main.tf` | Proxy in front of OpenAI, keys from one JSON secret. |
| `examples/bedrock/main.tf` | Proxy in front of Bedrock's OpenAI-compatible endpoint with a Bedrock API key (see gap 1). |
| `.gitignore` | State, `.terraform/`, tfvars. |

### Examples: `examples/production/` (new)

| File | Purpose |
| --- | --- |
| `README.md` | Which value goes where for Helm vs ECS, index of the configs. |
| `litellm/config.yaml` | LiteLLM with the built-in `llm_shield_proxy` guardrail (pre_call + post_call), keys from env. |
| `litellm/values.yaml` | LiteLLM Helm values excerpt that mounts the config and keys. |
| `open-webui/values.yaml` | open-webui Helm values excerpt: OpenAI connection to the proxy, key from a Secret, Ollama off. |
| `open-webui/docker-compose.yml` | Open WebUI on a VM pointed at a deployed proxy. |
| `langchain/shielded_chat.py` | `ChatOpenAI` via the proxy, streaming, per-conversation `X-Session-ID`. |

`examples/integrations/` (local evaluation) is untouched.

### `HANDOFF.md`

This file.

## What was verified on this branch

- `helm lint --strict deploy/helm/llm-shield-proxy` passed (Helm v3.16.3).
- `helm template` renders with defaults and with HPA + Vault Agent + ExternalSecret + ServiceMonitor + NetworkPolicy all on.
- `pytest tests/test_helm_render_and_alerts.py tests/test_k8s_webhook.py tests/test_health_and_alerts.py tests/test_public_docs_style.py tests/test_public_docs_links.py tests/test_integration_examples.py tests/test_examples_show_default_coverage.py tests/test_encryption_key_is_never_an_example.py` passed, except the promtool check, which was not run (promtool was not installed).
- `terraform fmt -check -recursive` and `terraform validate` passed for the module and both examples (Terraform 1.9.8, AWS provider 5.80.0).

Not verified: a real `helm install` on a cluster, a real `terraform apply`, the Vault Agent template against a live Vault, and the Bedrock endpoint.

## Commands for Claude Code to run

```bash
# 1. Python test suite (full, then the deployment-related subset)
pip install -e ".[dev]" -r requirements.txt
pytest -q
SHIELD_REQUIRE_HELM=1 pytest -v tests/test_helm_render_and_alerts.py tests/test_k8s_webhook.py tests/test_health_and_alerts.py

# 2. Helm (needs helm >= 3.16 and promtool on PATH for step 1's SHIELD_REQUIRE_HELM run)
helm lint --strict deploy/helm/llm-shield-proxy
helm template r deploy/helm/llm-shield-proxy > /dev/null
helm template r deploy/helm/llm-shield-proxy \
  --set autoscaling.enabled=true \
  --set vaultAgent.enabled=true \
  --set externalSecret.enabled=true \
  --set externalSecret.secretStoreRef.name=aws \
  --set 'externalSecret.dataFrom[0].extract.key=prod/llm-shield-proxy' \
  --set prometheus.serviceMonitor.enabled=true \
  --set prometheus.prometheusRule.enabled=true \
  --set networkPolicy.enabled=true
helm template r deploy/helm/llm-shield-proxy --set webhook.enabled=true > /dev/null
# Optional schema check (needs kubeconform)
helm template r deploy/helm/llm-shield-proxy --set autoscaling.enabled=true | kubeconform -strict -summary -ignore-missing-schemas

# 3. Terraform
cd deploy/terraform/aws-ecs
terraform fmt -check -recursive
for d in . examples/openai examples/bedrock; do (cd "$d" && terraform init -backend=false && terraform validate); done
# Optional: tflint && checkov -d .

# 4. Example syntax
python -m py_compile examples/production/langchain/shielded_chat.py
python -c "import glob,yaml; [yaml.safe_load(open(f)) for f in glob.glob('examples/production/**/*.y*ml', recursive=True)]"
```

## Follow-ups for Claude Code (code-level gaps found while writing the kits)

1. **Bedrock is not a real provider yet.** `DEFAULT_UPSTREAM_PROVIDER=bedrock` and `AWS_REGION` are accepted by `core/config.py` but nothing reads them. Add native SigV4 signing (botocore or `aws-requests-auth`) so the ECS task role / EKS IRSA can call `bedrock-runtime` without a long-lived API key; then give the Terraform task role `bedrock:InvokeModel*`.
2. **Metrics are too coarse for SLOs.** `llm_shield_requests_total` has only `status_code`; `llm_shield_latency_seconds` has no labels. Add bounded labels (`route`, `provider`, `upstream_status`), an upstream-only latency histogram, a blocked-request counter by reason, and time-to-first-byte for streams. Then add a Grafana dashboard JSON to the chart.
3. **Audit logs are not SIEM-ready.** Audit events go to stdout and an optional JSONL file with a signed hash chain, but there is no stable published schema and no mapping to OCSF / ECS / CEF, and no Splunk HEC, syslog or OTLP-logs sink. Add a versioned schema, a field mapping, and at least one network sink with back-pressure tied to `AUDIT_DURABILITY`.
4. **Rate limiting and vault state need Redis with more than one replica.** Document it in the chart (or add an optional Redis dependency) and make `/readyz` report when `REPLICAS>1` but `REDIS_URL` is empty.
5. **Chart extras.** Add `values.schema.json`, a Grafana dashboard ConfigMap, and an Ingress/Gateway API template; publish the chart to GHCR as an OCI artifact in `release.yml`.
6. **Image signing / SBOM.** Sign images with cosign and attach an SBOM in `docker-publish.yml`, so the Helm `image.digest` and the Terraform `image` can be pinned to a verified digest.
