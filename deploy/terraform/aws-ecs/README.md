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
| IAM | Execution role scoped to the listed secrets (and KMS key); empty task role |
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

Full examples: [`examples/openai`](examples/openai), [`examples/bedrock`](examples/bedrock).

Clients then use `module.llm_shield_proxy.base_url` as their OpenAI base URL and a
value from `VALID_VIRTUAL_KEYS` as their API key.

## Inputs (main ones)

| Name | Default | Description |
| --- | --- | --- |
| `secrets` | required | env var => Secrets Manager / SSM ARN; must include `VALID_VIRTUAL_KEYS` |
| `upstream_base_url` | `https://api.openai.com` | `UPSTREAM_BASE_URL` |
| `environment` | `{}` | Any other setting from `.env.example` |
| `image` | `ghcr.io/ninadphalak/llm-shield-proxy:1.12.0` | Pin a version or digest |
| `certificate_arn` | `""` | ACM cert; empty = HTTP on 80 (testing only) |
| `internal_alb` | `true` | Keep it internal |
| `redis_url_secret_arn` | `""` | Shared session vault / rate limits across tasks |
| `min_capacity` / `max_capacity` | 2 / 10 | Auto scaling bounds |

See [`variables.tf`](variables.tf) for all inputs and [`outputs.tf`](outputs.tf) for outputs.

## Known limits

- **More than one task needs Redis** for vault state that must survive across requests
  of one session (restore of masked values in replies). Without `REDIS_URL` each task
  keeps its own in-memory vault; the ALB does not pin sessions.
- **Bedrock with IAM (SigV4) is not supported yet** by the proxy itself; use the
  OpenAI-compatible endpoint with a Bedrock API key (see `examples/bedrock`).
- `ENABLE_EXT_PROC` is forced off: there is no Envoy sidecar on ECS.
