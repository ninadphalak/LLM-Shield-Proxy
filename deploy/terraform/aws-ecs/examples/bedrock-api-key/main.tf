# LLM-Shield-Proxy on ECS Fargate in front of Amazon Bedrock, through Bedrock's
# OpenAI-compatible Chat Completions endpoint authenticated with a Bedrock API key.
#
# Prefer ../bedrock, where the proxy signs with the task role and no Bedrock key is
# stored. Use this one where a Bedrock API key is required, or with a proxy image
# that has no BEDROCK_AUTH setting (1.12.0 and earlier).
# Verify the endpoint path and the model IDs offered on it for your region before use:
#   https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html
#
#   aws secretsmanager create-secret --name prod/llm-shield-bedrock \
#     --secret-string '{"VALID_VIRTUAL_KEYS":"<client key>","UPSTREAM_API_KEY":"<bedrock api key>"}'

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
  default = "us-west-2"
}
variable "vpc_id" { type = string }
variable "private_subnet_ids" { type = list(string) }
variable "secret_arn" { type = string }
variable "certificate_arn" {
  type    = string
  default = ""
}

module "llm_shield_proxy" {
  source = "../.."

  name               = "llm-shield-bedrock-key"
  vpc_id             = var.vpc_id
  private_subnet_ids = var.private_subnet_ids
  alb_subnet_ids     = var.private_subnet_ids
  certificate_arn    = var.certificate_arn

  allowed_ingress_cidrs = ["10.0.0.0/8"]

  # The client speaks the OpenAI protocol, so the proxy treats this as an OpenAI-style upstream.
  upstream_provider = "openai"
  upstream_base_url = "https://bedrock-runtime.${var.region}.amazonaws.com/openai"

  secrets = {
    VALID_VIRTUAL_KEYS = "${var.secret_arn}:VALID_VIRTUAL_KEYS::"
    UPSTREAM_API_KEY   = "${var.secret_arn}:UPSTREAM_API_KEY::"
  }

  environment = {
    # A caller with a key from VALID_VIRTUAL_KEYS gets the Bedrock key put in its place.
    # Do not set OVERRIDE_CLIENT_AUTH: it accepts callers that send no key at all.
    UPSTREAM_KEY_HEADER = "authorization"
  }
}

output "base_url" {
  value = module.llm_shield_proxy.base_url
}
