output "base_url" {
  description = "OpenAI-compatible base URL clients use (append nothing else)."
  value       = "${local.https ? "https" : "http"}://${aws_lb.this.dns_name}/v1"
}

output "alb_dns_name" {
  value = aws_lb.this.dns_name
}

output "alb_security_group_id" {
  value = aws_security_group.alb.id
}

output "task_security_group_id" {
  value = aws_security_group.task.id
}

output "task_role_arn" {
  value = aws_iam_role.task.arn
}

output "cluster_name" {
  value = aws_ecs_cluster.this.name
}

output "service_name" {
  value = aws_ecs_service.this.name
}

output "log_group_name" {
  value = aws_cloudwatch_log_group.this.name
}

output "task_role_name" {
  description = "Name of the task role, to attach more policies to."
  value       = aws_iam_role.task.name
}
