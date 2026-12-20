# LLM-Shield-Proxy on ECS Fargate in front of OpenAI.
#
#   aws secretsmanager create-secret --name prod/llm-shield-proxy \
#     --secret-string '{"VALID_VIRTUAL_KEYS":"<client key>","OPENAI_API_KEY":"<provider key>"}'

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40.0" }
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
variable "secret_arn" {
  description = "ARN of the JSON secret created above."
  type        = string
}
variable "caller_security_group_ids" {
  description = "Security groups of the apps (LiteLLM, Open WebUI, ...) that call the proxy."
  type        = list(string)
  default     = []
}

module "llm_shield_proxy" {
  source = "../.."

  name               = "llm-shield-openai"
  vpc_id             = var.vpc_id
  private_subnet_ids = var.private_subnet_ids
  alb_subnet_ids     = var.private_subnet_ids

  allowed_ingress_security_group_ids = var.caller_security_group_ids

  upstream_provider = "openai"
  upstream_base_url = "https://api.openai.com"

  secrets = {
    VALID_VIRTUAL_KEYS = "${var.secret_arn}:VALID_VIRTUAL_KEYS::"
    OPENAI_API_KEY     = "${var.secret_arn}:OPENAI_API_KEY::"
  }

  environment = {
    SHIELD_FAILURE_MODE = "FAIL_CLOSED"
  }

  tags = { app = "llm-shield-proxy", env = "prod" }
}

output "base_url" {
  value = module.llm_shield_proxy.base_url
}
