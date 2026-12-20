variable "name" {
  description = "Prefix for every resource name, such as llm-shield-proxy."
  type        = string
}

variable "vpc_id" {
  type = string
}

variable "subnet_ids" {
  description = "Private subnets for the cache nodes, in at least two Availability Zones when num_cache_clusters is above 1."
  type        = list(string)
}

variable "allowed_security_group_ids" {
  description = "Security groups that may connect on 6379, such as the proxy's ECS task or EKS node security group."
  type        = list(string)
  default     = []
}

variable "allowed_cidr_blocks" {
  description = "CIDR ranges that may connect on 6379. Prefer allowed_security_group_ids."
  type        = list(string)
  default     = []
}

variable "engine" {
  description = "redis (Redis OSS) or valkey. valkey needs AWS provider 5.74 or later."
  type        = string
  default     = "redis"

  validation {
    condition     = contains(["redis", "valkey"], var.engine)
    error_message = "engine must be redis or valkey."
  }
}

variable "engine_version" {
  description = "Engine version, such as 7.1 for redis or 8.0 for valkey."
  type        = string
  default     = "7.1"
}

variable "node_type" {
  description = "Cache node type. The proxy keeps small entries; cache.t4g.small suits most teams."
  type        = string
  default     = "cache.t4g.small"
}

variable "num_cache_clusters" {
  description = "Nodes in the replication group: 1 primary plus read replicas. 2 or more turns on automatic failover and Multi-AZ."
  type        = number
  default     = 2

  validation {
    condition     = var.num_cache_clusters >= 1 && var.num_cache_clusters <= 6
    error_message = "num_cache_clusters must be between 1 and 6."
  }
}

variable "kms_key_arn" {
  description = "Optional customer managed KMS key for the cache at rest and the REDIS_URL secret. Empty uses AWS managed keys."
  type        = string
  default     = ""
}

variable "snapshot_retention_limit" {
  description = "Days of automatic snapshots. 0 turns them off; session vaults expire within SESSION_TTL_SECONDS anyway."
  type        = number
  default     = 0
}

variable "maintenance_window" {
  type    = string
  default = "sun:05:00-sun:06:00"
}

variable "apply_immediately" {
  type    = bool
  default = false
}

variable "secret_recovery_window_in_days" {
  description = "Days Secrets Manager keeps the REDIS_URL secret after a destroy. 0 deletes it at once."
  type        = number
  default     = 7
}

variable "tags" {
  type    = map(string)
  default = {}
}
