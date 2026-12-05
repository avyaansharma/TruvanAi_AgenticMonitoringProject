variable "project_name" {
  description = "Short project prefix used for all AWS resource names and tags."
  type        = string
  default     = "truvanai"
}

variable "environment" {
  description = "Deployment environment (e.g. production, staging)."
  type        = string
  default     = "production"
}

variable "aws_region" {
  description = "AWS region to deploy TruvanAI infrastructure."
  type        = string
  default     = "ap-southeast-2"
}

variable "vpc_cidr" {
  description = "CIDR block for the TruvanAI VPC."
  type        = string
  default     = "10.42.0.0/16"
}

variable "container_image" {
  description = "Container image URI (e.g. ECR URI) for the TruvanAI FastAPI backend."
  type        = string
}

variable "desired_count" {
  description = "Number of ECS Fargate tasks for the TruvanAI API service."
  type        = number
  default     = 2
}

variable "task_cpu" {
  description = "Fargate task CPU units (e.g. 512, 1024)."
  type        = number
  default     = 1024
}

variable "task_memory" {
  description = "Fargate task memory in MiB (e.g. 1024, 2048)."
  type        = number
  default     = 2048
}

variable "alb_idle_timeout" {
  description = "ALB idle timeout in seconds (>= 300 recommended for long-running SSE crawl/observe streams)."
  type        = number
  default     = 300
}

variable "acm_certificate_arn" {
  description = "Optional ACM certificate ARN for HTTPS (443) on the ALB. Leave empty to expose HTTP only (e.g. behind Cloudflare/CDN)."
  type        = string
  default     = ""
}

variable "db_instance_class" {
  description = "RDS PostgreSQL 16 instance class."
  type        = string
  default     = "db.t4g.medium"
}

variable "db_engine_version" {
  description = "RDS PostgreSQL 16 engine version."
  type        = string
  default     = "16.16"
}

variable "db_multi_az" {
  description = "Whether to deploy RDS PostgreSQL 16 in Multi-AZ mode."
  type        = bool
  default     = true
}

variable "db_deletion_protection" {
  description = "Whether deletion protection is enabled on the RDS PostgreSQL 16 instance."
  type        = bool
  default     = true
}

variable "db_skip_final_snapshot" {
  description = "Whether to skip the final DB snapshot when destroying the RDS instance."
  type        = bool
  default     = false
}

variable "db_allocated_storage" {
  description = "Allocated storage in GiB for RDS PostgreSQL 16."
  type        = number
  default     = 50
}

variable "db_backup_retention_period" {
  description = "Automated backup retention period in days for RDS PostgreSQL 16."
  type        = number
  default     = 7
}

variable "db_name" {
  description = "Initial PostgreSQL database name."
  type        = string
  default     = "truvanai"
}

variable "db_username" {
  description = "Master username for RDS PostgreSQL 16."
  type        = string
  default     = "truvanai_admin"
}

variable "db_password" {
  description = "Master password for RDS PostgreSQL 16 (inject via TF_VAR_db_password or secrets pipeline)."
  type        = string
  sensitive   = true
}

variable "gemini_api_key" {
  description = "Google Gemini API key stored in AWS Secrets Manager."
  type        = string
  sensitive   = true
  default     = ""
}

variable "eventbridge_secret" {
  description = "Shared secret sent in X-TruvanAI-EventBridge-Secret header by EventBridge API Destination."
  type        = string
  sensitive   = true
}

variable "action_token" {
  description = "Optional static admin action token stored in AWS Secrets Manager."
  type        = string
  sensitive   = true
  default     = ""
}

variable "jwt_jwks_url" {
  description = "OIDC/JWT JWKS URL for production RBAC authentication."
  type        = string
  default     = ""
}

variable "jwt_issuer" {
  description = "Expected JWT issuer (iss)."
  type        = string
  default     = ""
}

variable "jwt_audience" {
  description = "Expected JWT audience (aud)."
  type        = string
  default     = ""
}

variable "cors_origins" {
  description = "Comma-separated allowed frontend origins (e.g. https://app.truvanai.com)."
  type        = string
  default     = ""
}

variable "cors_origin_regex" {
  description = "Optional regex pattern for allowed frontend CORS origins."
  type        = string
  default     = ""
}

variable "enable_cloudfront_https" {
  description = "Whether to provision a CloudFront HTTPS distribution in front of the ALB."
  type        = bool
  default     = true
}

variable "allow_public_view" {
  description = "Whether to allow unauthenticated View-Only read access via the X-TruvanAI-View-Only header (all mutating/action endpoints remain protected)."
  type        = bool
  default     = true
}

variable "s3_estate_bucket_name" {
  description = "Optional S3 bucket name containing AI workload manifests and OTel traces."
  type        = string
  default     = ""
}

variable "webhook_base_url" {
  description = "Public HTTPS base URL for the TruvanAI API (e.g. https://api.truvanai.com) used by EventBridge API Destination. Leave empty to auto-target CloudFront HTTPS or ALB HTTP."
  type        = string
  default     = ""
}
