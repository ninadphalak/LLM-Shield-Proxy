# LLM-Shield-Proxy on AWS ECS Fargate

A minimal Terraform module that runs LLM-Shield-Proxy behind an internal Application
Load Balancer, with provider keys injected from Secrets Manager or SSM, CPU-based
auto scaling and a read-only, non-root container.

```
apps (LiteLLM, Open WebUI, LangChain)
        │  OpenAI-compatible, virtual key
        ▼
internal ALB  ──►  ECS Fargate tasks (llm-shield-proxy, port 8000)
                        │  redacted request, real provider key
                        ▼
              OpenAI  /  Bedrock (OpenAI-compatible endpoint)
```

## What it creates

| Resource | Notes |
| --- | --- |
| ECS cluster, task definition, service | Fargate, `user 10001`, `readonlyRootFilesystem`, all capabilities dropped, `/tmp` scratch volume, circuit-breaker rollback |
| ALB, target group, listener | Internal by default; HTTPS when `certificate_arn` is set; 300 s idle timeout for streams; health check on `/readyz` |
| Security groups | ALB accepts only the CIDRs / security groups you list; tasks accept only the ALB |
| IAM | Execution role scoped to the listed secrets (and KMS key); task role with no permissions, or with Bedrock invoke rights on the listed models when `bedrock_auth = "sigv4"` |
| CloudWatch log group | `/ecs/<name>`, retention and optional KMS |
| App Auto Scaling | Target tracking on average CPU, `min_capacity`..`max_capacity` |

## Usage

```hcl
module "llm_shield_proxy" {
  source = "github.com/ninadphalak/LLM-Shield-Proxy//deploy/terraform/aws-ecs?ref=<tag>"

  vpc_id             = "vpc-..."
  private_subnet_ids = ["subnet-a", "subnet-b"]
  alb_subnet_ids     = ["subnet-a", "subnet-b"]
  allowed_ingress_security_group_ids = [aws_security_group.litellm.id]

  upstream_base_url = "https://api.openai.com"
  secrets = {
    VALID_VIRTUAL_KEYS = "arn:aws:secretsmanager:...:secret:prod/llm-shield-proxy-AbCdEf:VALID_VIRTUAL_KEYS::"
    OPENAI_API_KEY     = "arn:aws:secretsmanager:...:secret:prod/llm-shield-proxy-AbCdEf:OPENAI_API_KEY::"
  }
}
```

Full examples: [`examples/openai`](examples/openai), [`examples/bedrock`](examples/bedrock) (task role, no Bedrock key), [`examples/bedrock-api-key`](examples/bedrock-api-key).

Clients then use `module.llm_shield_proxy.base_url` as their OpenAI base URL and a
value from `VALID_VIRTUAL_KEYS` as their API key.

## Inputs (main ones)

| Name | Default | Description |
| --- | --- | --- |
| `secrets` | required | env var => Secrets Manager / SSM ARN; must include `VALID_VIRTUAL_KEYS` |
| `upstream_base_url` | `https://api.openai.com` | `UPSTREAM_BASE_URL` |
| `environment` | `{}` | Any other setting from `.env.example` |
| `image` | `ghcr.io/ninadphalak/llm-shield-proxy:v1.15.0` | Pin a version or digest |
| `certificate_arn` | `""` | ACM cert; empty = HTTP on 80 (testing only) |
| `internal_alb` | `true` | Keep it internal |
| `redis_url_secret_arn` | `""` | Shared session vault / rate limits across tasks |
| `bedrock_auth` | `api_key` | `BEDROCK_AUTH`. `sigv4`: sign Bedrock requests with the task role |
| `bedrock_model_arns` | `[]` | With `sigv4`: models and inference profiles the task role may invoke |
| `bedrock_guardrail_arns` | `[]` | With `sigv4`: guardrails clients may apply |
| `min_capacity` / `max_capacity` | 2 / 10 | Auto scaling bounds |

See [`variables.tf`](variables.tf) for all inputs and [`outputs.tf`](outputs.tf) for outputs.

## Bedrock with the task role

With `bedrock_auth = "sigv4"` the module sets `BEDROCK_AUTH=sigv4` on the proxy and gives
the task role one inline policy: `bedrock:InvokeModel` and
`bedrock:InvokeModelWithResponseStream` on `bedrock_model_arns`, and, if you list any,
`bedrock:ApplyGuardrail` and `bedrock:GetGuardrail` on `bedrock_guardrail_arns`. The
proxy picks the role up from the task's credentials endpoint; no Bedrock API key is
created or stored, so `secrets` needs only `VALID_VIRTUAL_KEYS`.

```hcl
  upstream_base_url  = "https://bedrock-runtime.us-west-2.amazonaws.com/openai"
  bedrock_auth       = "sigv4"
  bedrock_model_arns = ["arn:aws:bedrock:us-west-2::foundation-model/openai.gpt-oss-120b-1:0"]
```

- A cross-Region inference profile needs its own ARN and the foundation model in every
  Region it routes to, for example `arn:aws:bedrock:*::foundation-model/<model-id>`.
- Model, profile and guardrail IDs must be exact: the plan refuses `*` or `?` anywhere
  but the whole Region, so the role cannot be widened to every model by accident.
- `upstream_base_url` (or `FALLBACK_BASE_URL` in `environment`) must be an `https`
  Bedrock runtime host, or the proxy signs nothing; `terraform plan` warns if it is not.
- Set `BEDROCK_AUTH` only through `bedrock_auth`, so the policy and the proxy agree.
- The proxy image must have `BEDROCK_AUTH` (after 1.12.0). 1.12.0 ignores it, so keep
  `api_key` there and use [`examples/bedrock-api-key`](examples/bedrock-api-key).
- AWS documents `InvokeModel` and `InvokeModelWithResponseStream` for the invoke and
  Converse APIs. Its Chat Completions page does not name an action, so check a real call
  against your models before production.

## Known limits

- **More than one task needs Redis** for vault state that must survive across requests
  of one session (restore of masked values in replies). Without `REDIS_URL` each task
  keeps its own in-memory vault; the ALB does not pin sessions.
- **Bedrock with the task role needs a proxy image after 1.12.0** (`BEDROCK_AUTH`).
  With 1.12.0 use a Bedrock API key (see `examples/bedrock-api-key`).
- `ENABLE_EXT_PROC` is forced off: there is no Envoy sidecar on ECS.
