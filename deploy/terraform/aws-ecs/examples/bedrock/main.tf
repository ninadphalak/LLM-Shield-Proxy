# LLM-Shield-Proxy on ECS Fargate in front of Amazon Bedrock, signing each request with
# the ECS task role (BEDROCK_AUTH=sigv4). No Bedrock API key is created or stored: the
# role may invoke only the models listed below.
#
# Clients call the proxy's base_url with a virtual key on OpenAI paths; the proxy sends
# them to Bedrock's OpenAI-compatible Chat Completions endpoint
# (https://bedrock-runtime.<region>.amazonaws.com/openai/v1/chat/completions).
# Check which models that endpoint offers in your Region before use:
#   https://docs.aws.amazon.com/bedrock/latest/userguide/inference-chat-completions.html
#
# Needs a proxy image with BEDROCK_AUTH (after 1.12.0); set var.image to it.
#
#   aws secretsmanager create-secret --name prod/llm-shield-bedrock \
#     --secret-string '{"VALID_VIRTUAL_KEYS":"<client key>"}'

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
variable "image" {
  description = "Proxy image with BEDROCK_AUTH support, pinned to a version or digest."
  type        = string
}
variable "certificate_arn" {
  type    = string
  default = ""
}
variable "model_ids" {
  description = "Bedrock model IDs the proxy may call."
  type        = list(string)
  default     = ["openai.gpt-oss-120b-1:0", "openai.gpt-oss-20b-1:0"]
}

data "aws_partition" "current" {}

module "llm_shield_proxy" {
  source = "../.."

  name               = "llm-shield-bedrock"
  image              = var.image
  vpc_id             = var.vpc_id
  private_subnet_ids = var.private_subnet_ids
  alb_subnet_ids     = var.private_subnet_ids
  certificate_arn    = var.certificate_arn

  allowed_ingress_cidrs = ["10.0.0.0/8"]

  # The client speaks the OpenAI protocol, so the proxy treats this as an OpenAI-style upstream.
  upstream_provider = "openai"
  upstream_base_url = "https://bedrock-runtime.${var.region}.amazonaws.com/openai"

  # Sign with the task role; the role may invoke these models and nothing else.
  bedrock_auth = "sigv4"
  bedrock_model_arns = [
    for id in var.model_ids :
    "arn:${data.aws_partition.current.partition}:bedrock:${var.region}::foundation-model/${id}"
  ]

  # Only the client keys: there is no provider key to store.
  secrets = {
    VALID_VIRTUAL_KEYS = "${var.secret_arn}:VALID_VIRTUAL_KEYS::"
  }
}

output "base_url" {
  value = module.llm_shield_proxy.base_url
}

output "task_role_arn" {
  value = module.llm_shield_proxy.task_role_arn
}
