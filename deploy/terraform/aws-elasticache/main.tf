# ElastiCache (Redis OSS or Valkey) as the shared store of LLM-Shield-Proxy: session vaults,
# rate limits and agent-loop counts, so any replica can restore what another redacted.
#
# Cluster mode stays disabled: the proxy uses one Redis connection, not a cluster client,
# so ElastiCache Serverless and cluster-mode-enabled groups do not work with it.

locals {
  port = 6379
  # A replication group id is at most 40 characters, lower case.
  group_id = substr(lower(replace(var.name, "/[^a-zA-Z0-9-]/", "-")), 0, 40)
  failover = var.num_cache_clusters > 1
}

resource "aws_elasticache_subnet_group" "this" {
  name       = local.group_id
  subnet_ids = var.subnet_ids
  tags       = var.tags
}

resource "aws_security_group" "cache" {
  name        = "${var.name}-cache"
  description = "LLM-Shield-Proxy shared store"
  vpc_id      = var.vpc_id
  tags        = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "from_security_groups" {
  # count, not for_each: the ids usually come from another module and are unknown at plan.
  count                        = length(var.allowed_security_group_ids)
  security_group_id            = aws_security_group.cache.id
  referenced_security_group_id = var.allowed_security_group_ids[count.index]
  from_port                    = local.port
  to_port                      = local.port
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "from_cidrs" {
  count             = length(var.allowed_cidr_blocks)
  security_group_id = aws_security_group.cache.id
  cidr_ipv4         = var.allowed_cidr_blocks[count.index]
  from_port         = local.port
  to_port           = local.port
  ip_protocol       = "tcp"
}

# The AUTH token. It is kept in the Terraform state as well as in Secrets Manager: protect
# the state (encrypted remote backend) as you protect the secret.
resource "random_password" "auth" {
  length  = 64
  special = false
}

resource "aws_elasticache_replication_group" "this" {
  replication_group_id = local.group_id
  description          = "LLM-Shield-Proxy shared store (${var.name})"

  engine               = var.engine
  engine_version       = var.engine_version
  node_type            = var.node_type
  num_cache_clusters   = var.num_cache_clusters
  port                 = local.port

  subnet_group_name  = aws_elasticache_subnet_group.this.name
  security_group_ids = [aws_security_group.cache.id]

  automatic_failover_enabled = local.failover
  multi_az_enabled           = local.failover

  # TLS in transit is required for the AUTH token; the proxy connects with rediss://.
  transit_encryption_enabled = true
  auth_token                 = random_password.auth.result
  at_rest_encryption_enabled = true
  kms_key_id                 = var.kms_key_arn != "" ? var.kms_key_arn : null

  snapshot_retention_limit = var.snapshot_retention_limit
  maintenance_window       = var.maintenance_window
  apply_immediately        = var.apply_immediately

  tags = var.tags
}

# REDIS_URL, ready for the ECS module's redis_url_secret_arn or a Kubernetes Secret.
resource "aws_secretsmanager_secret" "redis_url" {
  name_prefix             = "${var.name}-redis-url-"
  description             = "REDIS_URL for LLM-Shield-Proxy (rediss:// with the AUTH token)"
  kms_key_id              = var.kms_key_arn != "" ? var.kms_key_arn : null
  recovery_window_in_days = var.secret_recovery_window_in_days
  tags                    = var.tags
}

resource "aws_secretsmanager_secret_version" "redis_url" {
  secret_id = aws_secretsmanager_secret.redis_url.id
  secret_string = format(
    "rediss://:%s@%s:%d/0",
    random_password.auth.result,
    aws_elasticache_replication_group.this.primary_endpoint_address,
    local.port,
  )
}
