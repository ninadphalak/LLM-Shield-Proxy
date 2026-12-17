output "redis_url_secret_arn" {
  description = "Secrets Manager secret holding REDIS_URL. Pass it to the aws-ecs module's redis_url_secret_arn."
  value       = aws_secretsmanager_secret.redis_url.arn
}

output "primary_endpoint_address" {
  value = aws_elasticache_replication_group.this.primary_endpoint_address
}

output "port" {
  value = local.port
}

output "security_group_id" {
  description = "Security group of the cache nodes."
  value       = aws_security_group.cache.id
}

output "replication_group_id" {
  value = aws_elasticache_replication_group.this.id
}
