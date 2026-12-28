# Production integration configs

Copy-paste configs for wiring common LLM stacks to an LLM-Shield-Proxy that you deployed
with [`deploy/helm/llm-shield-proxy`](../../deploy/helm/llm-shield-proxy) or
[`deploy/terraform/aws-ecs`](../../deploy/terraform/aws-ecs). For local, docker-compose
evaluation use [`examples/integrations`](../integrations) instead.

Two values change per environment:

| Placeholder | Kubernetes (Helm) | AWS ECS (Terraform) |
| --- | --- | --- |
| `SHIELD_BASE_URL` (root, no `/v1`) | `http://<release>-llm-shield-proxy.<ns>.svc:8000` | `module.llm_shield_proxy.base_url` without `/v1` |
| `SHIELD_VIRTUAL_KEY` | one entry of `VALID_VIRTUAL_KEYS` in the proxy's Secret | the same, from Secrets Manager |

For Amazon Bedrock without a Bedrock API key, let the proxy sign with its AWS role:
`aws.bedrockAuth=sigv4` and `aws.roleArn` in Helm, `bedrock_auth = "sigv4"` and
`bedrock_model_arns` in Terraform. The client side does not change.

| Stack | File | Pattern |
| --- | --- | --- |
| LiteLLM | [`litellm/config.yaml`](litellm/config.yaml), [`litellm/values.yaml`](litellm/values.yaml) | Built-in `llm_shield_proxy` guardrail (LiteLLM >= 1.106.0), keys from a Secret |
| Open WebUI | [`open-webui/values.yaml`](open-webui/values.yaml), [`open-webui/docker-compose.yml`](open-webui/docker-compose.yml) | Open WebUI's OpenAI connection points at the proxy |
| LangChain | [`langchain/shielded_chat.py`](langchain/shielded_chat.py) | `ChatOpenAI` with the proxy as `base_url`, per-conversation `X-Session-ID` |

Before production: pin image and package versions, and run the conformance check against
the exact versions you deploy. It is a separate package: `pip install pii-leak-benchmark`,
then `pii-leak-benchmark selfcheck --help`. See
[Conformance](../../website/docs/conformance/index.md).
