# Offline checks of the Bedrock wiring: `terraform test` with a mocked AWS provider, so no
# credentials or AWS calls are needed. Run from deploy/terraform/aws-ecs:
#   terraform init -backend=false && terraform test

mock_provider "aws" {
  # The provider checks policy JSON at plan time; the mock's random strings are not JSON.
  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
  mock_data "aws_region" {
    defaults = {
      name = "us-west-2"
    }
  }
}

variables {
  vpc_id             = "vpc-0123456789abcdef0"
  private_subnet_ids = ["subnet-aaaa", "subnet-bbbb"]
  alb_subnet_ids     = ["subnet-aaaa", "subnet-bbbb"]
  secrets = {
    VALID_VIRTUAL_KEYS = "arn:aws:secretsmanager:us-west-2:111122223333:secret:prod/llm-shield-AbCdEf:VALID_VIRTUAL_KEYS::"
  }
}

run "api_key_by_default_gives_the_task_role_no_bedrock_policy" {
  command = plan

  assert {
    condition     = length(aws_iam_role_policy.task_bedrock) == 0
    error_message = "The task role must have no Bedrock policy unless bedrock_auth is sigv4."
  }
  assert {
    condition     = local.environment["BEDROCK_AUTH"] == "api_key"
    error_message = "BEDROCK_AUTH must default to api_key."
  }
}

run "sigv4_grants_invoke_on_the_listed_models_only" {
  command = plan

  variables {
    upstream_base_url  = "https://bedrock-runtime.us-west-2.amazonaws.com/openai"
    bedrock_auth       = "sigv4"
    bedrock_model_arns = ["arn:aws:bedrock:us-west-2::foundation-model/openai.gpt-oss-120b-1:0"]
  }

  assert {
    condition     = local.environment["BEDROCK_AUTH"] == "sigv4"
    error_message = "The proxy must get BEDROCK_AUTH=sigv4."
  }
  assert {
    condition     = length(aws_iam_role_policy.task_bedrock) == 1
    error_message = "sigv4 must attach the Bedrock policy to the task role."
  }
  assert {
    condition = jsondecode(aws_iam_role_policy.task_bedrock[0].policy).Statement == [{
      Sid      = "InvokeBedrockModels"
      Effect   = "Allow"
      Action   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
      Resource = ["arn:aws:bedrock:us-west-2::foundation-model/openai.gpt-oss-120b-1:0"]
    }]
    error_message = "The policy must allow exactly InvokeModel and InvokeModelWithResponseStream on the listed models."
  }
}

run "guardrails_get_their_own_statement" {
  command = plan

  variables {
    upstream_base_url      = "https://bedrock-runtime.us-west-2.amazonaws.com/openai"
    bedrock_auth           = "sigv4"
    bedrock_model_arns     = ["arn:aws:bedrock:*::foundation-model/anthropic.claude-sonnet-4-5-20250929-v1:0", "arn:aws:bedrock:us-west-2:111122223333:inference-profile/us.anthropic.claude-sonnet-4-5-20250929-v1:0"]
    bedrock_guardrail_arns = ["arn:aws:bedrock:us-west-2:111122223333:guardrail/abc123"]
  }

  assert {
    condition = jsondecode(aws_iam_role_policy.task_bedrock[0].policy).Statement[1] == {
      Sid      = "ApplyBedrockGuardrails"
      Effect   = "Allow"
      Action   = ["bedrock:ApplyGuardrail", "bedrock:GetGuardrail"]
      Resource = ["arn:aws:bedrock:us-west-2:111122223333:guardrail/abc123"]
    }
    error_message = "Guardrails must get ApplyGuardrail and GetGuardrail on the listed guardrails only."
  }
  assert {
    condition     = length(jsondecode(aws_iam_role_policy.task_bedrock[0].policy).Statement[0].Resource) == 2
    error_message = "Every listed model and inference profile ARN must be in the invoke statement."
  }
}

run "sigv4_without_models_is_refused" {
  command = plan

  variables {
    upstream_base_url = "https://bedrock-runtime.us-west-2.amazonaws.com/openai"
    bedrock_auth      = "sigv4"
  }

  expect_failures = [aws_iam_role_policy.task_bedrock]
}

run "a_wildcard_model_arn_is_refused" {
  command = plan

  variables {
    bedrock_auth       = "sigv4"
    bedrock_model_arns = ["*"]
  }

  expect_failures = [var.bedrock_model_arns]
}

run "a_wildcard_model_id_is_refused" {
  command = plan

  variables {
    bedrock_auth       = "sigv4"
    bedrock_model_arns = ["arn:aws:bedrock:us-west-2::foundation-model/*"]
  }

  expect_failures = [var.bedrock_model_arns]
}

run "a_wildcard_inside_a_model_id_is_refused" {
  command = plan

  variables {
    bedrock_auth       = "sigv4"
    bedrock_model_arns = ["arn:aws:bedrock:*::foundation-model/anthropic.*"]
  }

  expect_failures = [var.bedrock_model_arns]
}

run "a_wildcard_guardrail_is_refused" {
  command = plan

  variables {
    bedrock_auth           = "sigv4"
    bedrock_model_arns     = ["arn:aws:bedrock:us-west-2::foundation-model/openai.gpt-oss-120b-1:0"]
    bedrock_guardrail_arns = ["arn:aws:bedrock:us-west-2:111122223333:guardrail/*"]
  }

  expect_failures = [var.bedrock_guardrail_arns]
}

run "bedrock_auth_in_environment_is_refused" {
  command = plan

  variables {
    environment = { BEDROCK_AUTH = "sigv4" }
  }

  expect_failures = [aws_ecs_task_definition.this]
}

run "sigv4_with_a_non_bedrock_upstream_warns" {
  command = plan

  variables {
    bedrock_auth       = "sigv4"
    bedrock_model_arns = ["arn:aws:bedrock:us-west-2::foundation-model/openai.gpt-oss-120b-1:0"]
  }

  expect_failures = [check.bedrock_settings]
}

run "a_bedrock_fallback_url_counts_as_a_signed_host" {
  command = plan

  variables {
    bedrock_auth       = "sigv4"
    bedrock_model_arns = ["arn:aws:bedrock:us-west-2::foundation-model/openai.gpt-oss-120b-1:0"]
    environment        = { FALLBACK_BASE_URL = "https://bedrock-runtime-fips.us-west-2.amazonaws.com/openai" }
  }

  assert {
    condition     = local.bedrock_runtime_host
    error_message = "A Bedrock FALLBACK_BASE_URL is signed for, so the module must not warn."
  }
}
