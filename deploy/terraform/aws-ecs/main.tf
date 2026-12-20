data "aws_region" "current" {}

locals {
  container_name = "llm-shield-proxy"
  container_port = 8000
  https          = var.certificate_arn != ""
  listener_port  = local.https ? 443 : 80

  base_environment = {
    HOST                      = "0.0.0.0"
    PORT                      = tostring(local.container_port)
    UPSTREAM_BASE_URL         = var.upstream_base_url
    DEFAULT_UPSTREAM_PROVIDER = var.upstream_provider
    AWS_REGION                = data.aws_region.current.name
    # "sigv4": Bedrock requests are signed with the task role below (see bedrock_auth).
    BEDROCK_AUTH = var.bedrock_auth
    # No Envoy in front on ECS: a listener that cannot start would fail the task.
    ENABLE_EXT_PROC   = "false"
    TELEMETRY_ENABLED = "false"
    LOG_LEVEL         = "INFO"
    # Lets start-up warn or refuse when tasks scale out without REDIS_URL (SHARED_STATE_CHECK).
    EXPECTED_REPLICAS = tostring(var.max_capacity)
  }
  environment = merge(local.base_environment, var.environment)

  bedrock_sigv4 = var.bedrock_auth == "sigv4"
  # The proxy signs only for an https Bedrock runtime host (also FIPS, VPC endpoint, China)
  # named by UPSTREAM_BASE_URL or FALLBACK_BASE_URL.
  bedrock_host_pattern = "^https://(vpce-[a-z0-9-]+\\.)?bedrock-runtime(-fips)?\\.[a-z0-9-]+\\.(vpce\\.)?amazonaws\\.com(\\.cn)?(:[0-9]+)?(/|$)"
  bedrock_runtime_host = anytrue([
    for url in [var.upstream_base_url, lookup(var.environment, "FALLBACK_BASE_URL", "")] :
    can(regex(local.bedrock_host_pattern, lower(url)))
  ])

  secrets = merge(
    var.secrets,
    var.redis_url_secret_arn != "" ? { REDIS_URL = var.redis_url_secret_arn } : {}
  )

  # Secrets Manager ARNs may carry a ":<json-key>::" suffix; IAM needs the bare secret ARN.
  secret_resource_arns = distinct([
    for arn in values(local.secrets) :
    can(regex("^arn:[^:]+:secretsmanager:", arn)) ? join(":", slice(split(":", arn), 0, 7)) : arn
  ])
}

# --- Logs ------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "this" {
  name              = "/ecs/${var.name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn != "" ? var.kms_key_arn : null
  tags              = var.tags
}

# --- IAM -------------------------------------------------------------------------

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

# Execution role: pulls the image, writes logs, reads the secrets at task start.
resource "aws_iam_role" "execution" {
  name               = "${var.name}-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "execution_managed" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "execution_secrets" {
  statement {
    sid       = "ReadProxySecrets"
    actions   = ["secretsmanager:GetSecretValue", "ssm:GetParameters"]
    resources = local.secret_resource_arns
  }

  dynamic "statement" {
    for_each = var.kms_key_arn != "" ? [1] : []
    content {
      sid       = "DecryptProxySecrets"
      actions   = ["kms:Decrypt"]
      resources = [var.kms_key_arn]
    }
  }
}

resource "aws_iam_role_policy" "execution_secrets" {
  name   = "${var.name}-secrets"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution_secrets.json
}

# Task role: what the proxy process itself may call. No permissions unless
# bedrock_auth = "sigv4", which adds the Bedrock policy below.
resource "aws_iam_role" "task" {
  name               = "${var.name}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
  tags               = var.tags
}

# Under BEDROCK_AUTH=sigv4 the proxy signs Bedrock requests with this role. It may invoke
# the listed models (streaming included) and apply the listed guardrails, nothing else.
locals {
  bedrock_statements = concat(
    [{
      Sid      = "InvokeBedrockModels"
      Effect   = "Allow"
      Action   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
      Resource = var.bedrock_model_arns
    }],
    length(var.bedrock_guardrail_arns) > 0 ? [{
      Sid      = "ApplyBedrockGuardrails"
      Effect   = "Allow"
      Action   = ["bedrock:ApplyGuardrail", "bedrock:GetGuardrail"]
      Resource = var.bedrock_guardrail_arns
    }] : []
  )
}

resource "aws_iam_role_policy" "task_bedrock" {
  count = local.bedrock_sigv4 ? 1 : 0
  name  = "${var.name}-bedrock"
  role  = aws_iam_role.task.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.bedrock_statements
  })

  lifecycle {
    precondition {
      condition     = length(var.bedrock_model_arns) > 0
      error_message = "bedrock_auth = \"sigv4\" needs bedrock_model_arns: the models the task role may invoke."
    }
  }
}

# Warnings only: the plan still applies.
check "bedrock_settings" {
  assert {
    condition     = local.bedrock_sigv4 || (length(var.bedrock_model_arns) == 0 && length(var.bedrock_guardrail_arns) == 0)
    error_message = "bedrock_model_arns and bedrock_guardrail_arns are used only with bedrock_auth = \"sigv4\"; with \"api_key\" the task role gets no Bedrock policy."
  }
  assert {
    condition     = !local.bedrock_sigv4 || local.bedrock_runtime_host
    error_message = "bedrock_auth = \"sigv4\" but neither upstream_base_url nor FALLBACK_BASE_URL is an https Bedrock runtime host (https://bedrock-runtime.<region>.amazonaws.com), so the proxy signs nothing."
  }
}

# --- Networking ------------------------------------------------------------------

resource "aws_security_group" "alb" {
  name        = "${var.name}-alb"
  description = "LLM-Shield-Proxy load balancer"
  vpc_id      = var.vpc_id
  tags        = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "alb_cidr" {
  for_each          = toset(var.allowed_ingress_cidrs)
  security_group_id = aws_security_group.alb.id
  cidr_ipv4         = each.value
  from_port         = local.listener_port
  to_port           = local.listener_port
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "alb_sg" {
  for_each                     = toset(var.allowed_ingress_security_group_ids)
  security_group_id            = aws_security_group.alb.id
  referenced_security_group_id = each.value
  from_port                    = local.listener_port
  to_port                      = local.listener_port
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "alb_to_tasks" {
  security_group_id            = aws_security_group.alb.id
  referenced_security_group_id = aws_security_group.task.id
  from_port                    = local.container_port
  to_port                      = local.container_port
  ip_protocol                  = "tcp"
}

resource "aws_security_group" "task" {
  name        = "${var.name}-task"
  description = "LLM-Shield-Proxy tasks"
  vpc_id      = var.vpc_id
  tags        = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "task_from_alb" {
  security_group_id            = aws_security_group.task.id
  referenced_security_group_id = aws_security_group.alb.id
  from_port                    = local.container_port
  to_port                      = local.container_port
  ip_protocol                  = "tcp"
}

# HTTPS to the provider, Secrets Manager and ECR. Narrow with VPC endpoints / prefix lists.
resource "aws_vpc_security_group_egress_rule" "task_https" {
  security_group_id = aws_security_group.task.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "task_redis" {
  count             = var.redis_url_secret_arn != "" ? 1 : 0
  security_group_id = aws_security_group.task.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 6379
  to_port           = 6379
  ip_protocol       = "tcp"
}

# --- Load balancer ---------------------------------------------------------------

resource "aws_lb" "this" {
  name                       = substr(var.name, 0, 32)
  load_balancer_type         = "application"
  internal                   = var.internal_alb
  subnets                    = var.alb_subnet_ids
  security_groups            = [aws_security_group.alb.id]
  drop_invalid_header_fields = true
  # Streaming completions can stay open for minutes.
  idle_timeout = 300
  tags         = var.tags
}

resource "aws_lb_target_group" "this" {
  name                 = substr("${var.name}-tg", 0, 32)
  port                 = local.container_port
  protocol             = "HTTP"
  target_type          = "ip"
  vpc_id               = var.vpc_id
  deregistration_delay = 30

  health_check {
    path                = "/readyz"
    matcher             = "200"
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  tags = var.tags
}

resource "aws_lb_listener" "this" {
  load_balancer_arn = aws_lb.this.arn
  port              = local.listener_port
  protocol          = local.https ? "HTTPS" : "HTTP"
  ssl_policy        = local.https ? "ELBSecurityPolicy-TLS13-1-2-2021-06" : null
  certificate_arn   = local.https ? var.certificate_arn : null

  lifecycle {
    precondition {
      condition     = var.internal_alb || local.https
      error_message = "An internet-facing ALB needs certificate_arn: plain HTTP would carry keys and prompts in clear text."
    }
  }

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.this.arn
  }
}

# --- ECS -------------------------------------------------------------------------

resource "aws_ecs_cluster" "this" {
  name = var.name

  setting {
    name  = "containerInsights"
    value = var.enable_container_insights ? "enabled" : "disabled"
  }

  tags = var.tags
}

resource "aws_ecs_task_definition" "this" {
  family                   = var.name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.cpu
  memory                   = var.memory
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }

  volume {
    name = "tmp"
  }

  lifecycle {
    precondition {
      condition     = !contains(keys(var.environment), "BEDROCK_AUTH")
      error_message = "Set BEDROCK_AUTH with the bedrock_auth variable, not in environment: the task role's Bedrock policy follows bedrock_auth."
    }
  }

  container_definitions = jsonencode([
    {
      name                   = local.container_name
      image                  = var.image
      essential              = true
      user                   = "10001:10001"
      readonlyRootFilesystem = true
      portMappings = [{
        containerPort = local.container_port
        protocol      = "tcp"
      }]
      mountPoints = [{
        sourceVolume  = "tmp"
        containerPath = "/tmp"
        readOnly      = false
      }]
      environment = [for k, v in local.environment : { name = k, value = v }]
      secrets     = [for k, v in local.secrets : { name = k, valueFrom = v }]
      # The image has no curl; Python is always there.
      healthCheck = {
        command     = ["CMD-SHELL", "python -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/livez')\" || exit 1"]
        interval    = 15
        timeout     = 5
        retries     = 3
        startPeriod = 20
      }
      stopTimeout = 40
      linuxParameters = {
        capabilities = { drop = ["ALL"] }
      }
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.this.name
          awslogs-region        = data.aws_region.current.name
          awslogs-stream-prefix = "proxy"
        }
      }
    }
  ])

  tags = var.tags
}

resource "aws_ecs_service" "this" {
  name                               = var.name
  cluster                            = aws_ecs_cluster.this.id
  task_definition                    = aws_ecs_task_definition.this.arn
  desired_count                      = var.desired_count
  launch_type                        = "FARGATE"
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200
  health_check_grace_period_seconds  = 30
  enable_execute_command             = false

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.task.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.this.arn
    container_name   = local.container_name
    container_port   = local.container_port
  }

  lifecycle {
    # Auto scaling owns the count after the first apply.
    ignore_changes = [desired_count]
  }

  depends_on = [aws_lb_listener.this]
  tags       = var.tags
}

resource "aws_appautoscaling_target" "this" {
  service_namespace  = "ecs"
  resource_id        = "service/${aws_ecs_cluster.this.name}/${aws_ecs_service.this.name}"
  scalable_dimension = "ecs:service:DesiredCount"
  min_capacity       = var.min_capacity
  max_capacity       = var.max_capacity
}

resource "aws_appautoscaling_policy" "cpu" {
  name               = "${var.name}-cpu"
  policy_type        = "TargetTrackingScaling"
  service_namespace  = aws_appautoscaling_target.this.service_namespace
  resource_id        = aws_appautoscaling_target.this.resource_id
  scalable_dimension = aws_appautoscaling_target.this.scalable_dimension

  target_tracking_scaling_policy_configuration {
    target_value       = var.cpu_target_percent
    scale_in_cooldown  = 300
    scale_out_cooldown = 60

    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
  }
}
