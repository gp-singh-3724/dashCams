output "gateway_service_name" {
  description = "ECS service name of the JT/T 808 control plane. Also the Application Auto Scaling resource id suffix."
  value       = aws_ecs_service.gateway.name
}

output "media_service_name" {
  description = "ECS service name of the JT/T 1078 media plane."
  value       = aws_ecs_service.media.name
}

output "gateway_security_group_id" {
  description = "Security group of the gateway tasks. Pass to the data module as a client_security_group_id so Postgres and Redis admit it; this module grants no ingress on their behalf."
  value       = aws_security_group.gateway.id
}

output "media_security_group_id" {
  description = "Security group of the media tasks, for the same purpose."
  value       = aws_security_group.media.id
}

output "gateway_task_role_arn" {
  description = "Runtime identity of the gateway container. Bucket policies and KMS key policies that need to name the principal should use this, not the execution role."
  value       = aws_iam_role.gateway_task.arn
}

output "media_task_role_arn" {
  description = "Runtime identity of the media container."
  value       = aws_iam_role.media_task.arn
}

output "gateway_log_group_name" {
  description = "CloudWatch Logs group for the gateway, for metric filters and dashboards in the observability module."
  value       = aws_cloudwatch_log_group.gateway.name
}

output "media_log_group_name" {
  description = "CloudWatch Logs group for the media plane."
  value       = aws_cloudwatch_log_group.media.name
}

output "log_kms_key_arn" {
  description = "Customer-managed key encrypting both task log groups. A log-analysis consumer, a subscription filter destination, or an operator reading with `aws logs filter-log-events` needs kms:Decrypt on this."
  value       = aws_kms_key.logs.arn
}
