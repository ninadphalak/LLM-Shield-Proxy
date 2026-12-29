# Shared store on AWS ElastiCache

Run more than one LLM-Shield-Proxy replica only with a shared store. Without `REDIS_URL`
each replica keeps its own session vaults, rate limits and agent-loop counts. A load
balancer does not keep a session on one replica, so:

- a restore that reaches another replica than its redaction, such as a
  `/v1/guard/rehydrate` call after `/v1/guard/redact`, or a reply that uses a stand-in an
  earlier turn got on another replica, leaves the stand-ins in the text;
- without `SHIELD_ENCRYPTION_KEY`, the same value gets a different stand-in on each replica,
  because each process seeds its stand-ins from its own random key;
- each replica applies the rate limits and the agent-loop breaker on its own.

This module creates an ElastiCache replication group (Redis OSS or Valkey) with TLS in
transit, an AUTH token and encryption at rest, and puts the full `REDIS_URL`
(`rediss://:<token>@<primary endpoint>:6379/0`) in a Secrets Manager secret. The URL is
never written into a task definition or a pod spec.

## Usage with the ECS module

```hcl
module "shared_store" {
  source = "github.com/ninadphalak/llm-shield-proxy//deploy/terraform/aws-elasticache"

  name                       = "llm-shield-proxy"
  vpc_id                     = var.vpc_id
  subnet_ids                 = var.private_subnet_ids
  allowed_security_group_ids = [module.llm_shield_proxy.task_security_group_id]
}

module "llm_shield_proxy" {
  source = "github.com/ninadphalak/llm-shield-proxy//deploy/terraform/aws-ecs"
  # ... as in its README ...

  redis_url_secret_arn = module.shared_store.redis_url_secret_arn

  environment = {
    # The most tasks auto scaling can run, so a task without REDIS_URL can tell it has
    # neighbours. "refuse" stops such a task instead of starting it with its own state.
    EXPECTED_REPLICAS  = "10"
    SHARED_STATE_CHECK = "refuse"
  }
}
```

The two modules refer to each other's outputs, which Terraform resolves resource by
resource: the task security group comes first, then the cache, then the task definition.
If the secret uses `kms_key_arn`, give the ECS module the same `kms_key_arn` so its
execution role can decrypt it.

## Usage with the Helm chart (EKS)

Copy the URL into a Kubernetes Secret (or sync it with the External Secrets Operator),
allow the node or pod security group in `allowed_security_group_ids`, and set:

```yaml
config:
  redisUrlSecret:
    name: llm-shield-redis
    key: REDIS_URL
  sharedStateCheck: refuse
```

```bash
kubectl create secret generic llm-shield-redis \
  --from-literal=REDIS_URL="$(aws secretsmanager get-secret-value \
      --secret-id <redis_url_secret_arn> --query SecretString --output text)"
```

## Inputs (main ones)

| Name | Default | Description |
| --- | --- | --- |
| `name` | required | Prefix for resource names |
| `vpc_id`, `subnet_ids` | required | Private subnets, two Availability Zones or more for failover |
| `allowed_security_group_ids` | `[]` | Who may connect on 6379 |
| `engine` / `engine_version` | `redis` / `7.1` | `valkey` needs AWS provider 5.74 or later |
| `node_type` | `cache.t4g.small` | |
| `num_cache_clusters` | `2` | 2 or more turns on automatic failover and Multi-AZ |
| `kms_key_arn` | `""` | Customer managed key for the cache and the secret |

## Outputs

`redis_url_secret_arn`, `primary_endpoint_address`, `port`, `security_group_id`,
`replication_group_id`.

## Known limits

- **Cluster mode stays disabled.** The proxy uses one Redis connection, not a cluster
  client, so ElastiCache Serverless and cluster-mode-enabled groups do not work.
- **The AUTH token is in the Terraform state.** Keep the state in an encrypted remote
  backend with access limited like the secret's.
- **A failover drops open connections.** Requests in flight then follow
  `SHIELD_FAILURE_MODE`: `FAIL_CLOSED` answers HTTP 503 until the new primary answers.
- The cache holds session vaults: the values that were replaced and their stand-ins, for
  `SESSION_TTL_SECONDS`, and the values of Responses API requests without a session id, for
  `NEXT_TURN_VALUES_SECONDS`. Treat it as you treat the data the proxy protects.
