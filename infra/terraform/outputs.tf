output "alb_dns_name" {
  description = "DNS name of the Application Load Balancer fronting the TruvanAI API."
  value       = aws_lb.api.dns_name
}

output "rds_endpoint" {
  description = "VPC-private RDS PostgreSQL 16 endpoint."
  value       = aws_db_instance.postgres.endpoint
}

output "ecs_cluster_name" {
  description = "ECS Fargate cluster name."
  value       = aws_ecs_cluster.main.name
}

output "ecs_service_name" {
  description = "ECS Fargate service name."
  value       = aws_ecs_service.api.name
}

output "ecs_task_role_arn" {
  description = "Least-privilege IAM Task Role ARN attached to TruvanAI ECS tasks."
  value       = aws_iam_role.ecs_task.arn
}

output "eventbridge_rule_arn" {
  description = "ARN of the real-time AI governance EventBridge rule."
  value       = aws_cloudwatch_event_rule.ai_governance_watch.arn
}

output "eventbridge_api_destination_arn" {
  description = "ARN of the EventBridge API Destination posting to /api/events/aws-eventbridge."
  value       = aws_cloudwatch_event_api_destination.truvanai_webhook.arn
}

output "eventbridge_dlq_arn" {
  description = "ARN of the SQS Dead-Letter Queue for failed EventBridge webhook deliveries."
  value       = aws_sqs_queue.eventbridge_dlq.arn
}

output "ecr_repository_url" {
  description = "URL of the ECR repository for the TruvanAI API container image."
  value       = aws_ecr_repository.api.repository_url
}

output "cloudfront_https_url" {
  description = "CloudFront HTTPS URL fronting the TruvanAI API ALB."
  value       = var.enable_cloudfront_https ? "https://${aws_cloudfront_distribution.api[0].domain_name}" : ""
}

output "private_app_subnet_ids" {
  description = "IDs of the private application subnets for ECS tasks."
  value       = aws_subnet.private_app[*].id
}

output "ecs_security_group_id" {
  description = "ID of the security group attached to TruvanAI ECS tasks."
  value       = aws_security_group.ecs.id
}

output "ecs_task_definition_arn" {
  description = "ARN of the TruvanAI API ECS task definition."
  value       = aws_ecs_task_definition.api.arn
}
