variable "name" {
  description = "Name prefix for every resource (cluster, service, ALB, log group, IAM roles)."
  type        = string
  default     = "llm-shield-proxy"
}

variable "vpc_id" {
  description = "VPC the service and its load balancer run in."
  type        = string
}

variable "private_subnet_ids" {
  description = "Subnets for the Fargate tasks. They need egress to the provider (NAT gateway or VPC endpoints)."
  type        = list(string)
}

variable "alb_subnet_ids" {
  description = "Subnets for the load balancer. Private subnets for an internal ALB (the default)."
  type        = list(string)
}

variable "internal_alb" {
  description = "Keep the ALB internal. The proxy holds a provider key: never expose it to the internet without auth in front."
  type        = bool
  default     = true
}

variable "allowed_ingress_cidrs" {
  description = "CIDRs allowed to call the ALB listener."
  type        = list(string)
  default     = []
}

variable "allowed_ingress_security_group_ids" {
  description = "Security groups (e.g. your app or LiteLLM tasks) allowed to call the ALB listener."
  type        = list(string)
  default     = []
}

variable "certificate_arn" {
  description = "ACM certificate for an HTTPS listener on 443. Empty: plain HTTP on 80 (internal testing only)."
  type        = string
  default     = ""
}

variable "image" {
  description = "Container image, pinned to a version or digest."
  type        = string
  default     = "ghcr.io/ninadphalak/llm-shield-proxy:v1.16.0"
}

variable "cpu" {
  description = "Fargate task CPU units."
  type        = number
  default     = 512
}

variable "memory" {
  description = "Fargate task memory (MiB). The proxy idles at about 75-100 MiB."
  type        = number
  default     = 1024
}

variable "desired_count" {
  type    = number
  default = 2
}

variable "min_capacity" {
  type    = number
  default = 2
}

variable "max_capacity" {
  type    = number
  default = 10
}

variable "cpu_target_percent" {
  description = "Target average CPU for service auto scaling."
  type        = number
  default     = 60
}

variable "upstream_provider" {
  description = "openai, azure, anthropic or bedrock. Sets DEFAULT_UPSTREAM_PROVIDER. Note: the proxy routes by UPSTREAM_BASE_URL host, and \"bedrock\" has no effect yet."
  type        = string
  default     = "openai"

  validation {
    condition     = contains(["openai", "azure", "anthropic", "bedrock"], var.upstream_provider)
    error_message = "upstream_provider must be one of openai, azure, anthropic, bedrock."
  }
}

variable "upstream_base_url" {
  description = "UPSTREAM_BASE_URL. The module always sets it, so every request goes to this one address; use one deployment for each provider. For Bedrock's OpenAI-compatible endpoint: https://bedrock-runtime.<region>.amazonaws.com/openai (see examples/bedrock and examples/bedrock-api-key)."
  type        = string
  default     = "https://api.openai.com"
}

variable "secrets" {
  description = <<-EOT
    Map of env var name => Secrets Manager or SSM Parameter ARN. ECS injects each at
    task start; values never appear in the task definition. Must include
    VALID_VIRTUAL_KEYS and, unless bedrock_auth = "sigv4", a provider key
    (OPENAI_API_KEY or UPSTREAM_API_KEY).
    For one JSON secret use "<secret-arn>:<json-key>::" as the value.
  EOT
  type        = map(string)

  validation {
    condition     = contains(keys(var.secrets), "VALID_VIRTUAL_KEYS")
    error_message = "secrets must include VALID_VIRTUAL_KEYS: the proxy rejects every request without it."
  }
}

variable "environment" {
  description = "Extra non-secret environment variables (any setting from .env.example). BEDROCK_AUTH is set by bedrock_auth, not here."
  type        = map(string)
  default     = {}
}

variable "bedrock_auth" {
  description = <<-EOT
    BEDROCK_AUTH for the proxy. "api_key": Bedrock is called with a Bedrock API key from
    `secrets` (UPSTREAM_API_KEY), like any other provider. "sigv4": the proxy signs each
    Bedrock request with this module's task role, so no Bedrock key is stored anywhere;
    set bedrock_model_arns to the models the role may call. Needs an image with signing
    support (BEDROCK_AUTH, LLM-Shield-Proxy after 1.12.0).
  EOT
  type        = string
  default     = "api_key"

  validation {
    condition     = contains(["api_key", "sigv4"], var.bedrock_auth)
    error_message = "bedrock_auth must be \"api_key\" or \"sigv4\"."
  }
}

variable "bedrock_model_arns" {
  description = <<-EOT
    With bedrock_auth = "sigv4": the Bedrock resources the task role may invoke
    (bedrock:InvokeModel and bedrock:InvokeModelWithResponseStream, nothing else).
    Foundation models: arn:<partition>:bedrock:<region>::foundation-model/<model-id>.
    A cross-Region inference profile needs the profile ARN and the foundation model in
    every Region it routes to (arn:<partition>:bedrock:*::foundation-model/<model-id>).
    A wildcard is accepted only in the Region; the model or profile ID must be exact.
  EOT
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for arn in var.bedrock_model_arns : can(regex("^arn:aws[a-z-]*:bedrock:([a-z0-9-]+|\\*):([0-9]{12})?:[a-z-]+/[^*?]+$", arn))])
    error_message = "Each bedrock_model_arns entry must be a Bedrock ARN with an exact model or profile ID, such as arn:aws:bedrock:us-east-1::foundation-model/<model-id>. \"*\" and \"?\" are accepted only as the whole Region, so the role cannot reach every model."
  }
}

variable "bedrock_guardrail_arns" {
  description = "With bedrock_auth = \"sigv4\": Bedrock guardrails clients may apply through the X-Amzn-Bedrock-Guardrail* headers (bedrock:ApplyGuardrail and bedrock:GetGuardrail). Empty: none."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for arn in var.bedrock_guardrail_arns : can(regex("^arn:aws[a-z-]*:bedrock:[a-z0-9-]+:[0-9]{12}:guardrail/[^*?]+$", arn))])
    error_message = "Each bedrock_guardrail_arns entry must be one guardrail's ARN, without wildcards: arn:aws:bedrock:<region>:<account>:guardrail/<id>."
  }
}

variable "redis_url_secret_arn" {
  description = "Optional secret holding REDIS_URL. Needed for shared vault state and rate limiting across more than one task."
  type        = string
  default     = ""
}

variable "log_retention_days" {
  type    = number
  default = 30
}

variable "kms_key_arn" {
  description = "Optional KMS key for the log group and for decrypting the secrets."
  type        = string
  default     = ""
}

variable "enable_container_insights" {
  type    = bool
  default = true
}

variable "tags" {
  type    = map(string)
  default = {}
}
