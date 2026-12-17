# A shared store for LLM-Shield-Proxy replicas: ElastiCache with TLS, an AUTH token and
# REDIS_URL in Secrets Manager.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws    = { source = "hashicorp/aws", version = ">= 5.40.0" }
    random = { source = "hashicorp/random", version = ">= 3.5.0" }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "us-east-1"
}
variable "vpc_id" { type = string }
variable "private_subnet_ids" { type = list(string) }
variable "proxy_security_group_ids" {
  description = "Security groups of the proxy's tasks, pods or nodes."
  type        = list(string)
}

module "shared_store" {
  source = "../.."

  name                       = "llm-shield-proxy"
  vpc_id                     = var.vpc_id
  subnet_ids                 = var.private_subnet_ids
  allowed_security_group_ids = var.proxy_security_group_ids

  tags = { app = "llm-shield-proxy", env = "prod" }
}

output "redis_url_secret_arn" {
  value = module.shared_store.redis_url_secret_arn
}
