# TruvanAI Terraform Infrastructure (`infra/terraform/`)

This directory defines the production AWS infrastructure for **TruvanAI**:

- **Compute**: ECS Fargate service running the multi-stage non-root `Dockerfile` behind an Application Load Balancer (`idle_timeout = var.alb_idle_timeout`, default **300 seconds** so long-running `/api/crawl/stream` and `/api/observe/stream` SSE streams do not time out).
- **Database**: VPC-private Amazon RDS PostgreSQL 16 (`publicly_accessible = false`, `storage_encrypted = true`, `multi_az = true`, and `rds.force_ssl = 1`).
- **Secrets**: AWS Secrets Manager (`database-url`, `gemini-api-key`, `eventbridge-secret`, `action-token`) injected into ECS tasks at runtime.
- **Least-Privilege IAM (`iam_policy.tf`)**: Published read-only discovery policy (`truvanai-<env>-crawler-least-privilege`) with inline comments documenting every crawler permission (`sts`, `s3`, `ssm`, `logs`, `bedrock`, `bedrock-agent`, `sagemaker`, `lambda`, `iam`, `ecs`, `states`, `apigateway`, `cloudtrail`).
- **Real-Time EventBridge Pipeline (`eventbridge.tf`)**:
  - EventBridge Rule (`truvanai-ai-governance-watch`) matching CloudTrail AI API calls.
  - EventBridge Connection (`truvanai-webhook-connection`) authenticating with `X-TruvanAI-EventBridge-Secret`.
  - EventBridge API Destination (`truvanai-webhook-destination`) invoking `POST /api/events/aws-eventbridge` (rate limit 10 req/s).
  - Target `RetryPolicy` (`MaximumRetryAttempts = 3`, `MaximumEventAgeInSeconds = 3600`) and SQS Dead-Letter Queue (`truvanai-<env>-eventbridge-dlq`).

## Usage

```bash
cd infra/terraform
terraform init
terraform plan \
  -var="container_image=<account>.dkr.ecr.ap-southeast-2.amazonaws.com/truvanai-api:latest" \
  -var="webhook_base_url=https://api.truvanai.example.com" \
  -var="db_password=$TF_VAR_db_password" \
  -var="eventbridge_secret=$TF_VAR_eventbridge_secret"
terraform apply
```

Run database migrations before rolling out a new API task revision (for example via a one-off ECS task running `python scripts/migrate.py`). `TRUVANAI_AUTO_MIGRATE` is set to `false` on the API service so multiple ECS replicas never race on schema migrations.

## MVP App Runner Subset (Lightweight Alternative)

For early-stage pilots or low-traffic staging environments where a full VPC + NAT Gateway + ALB + ECS Fargate topology is heavier than needed, you can deploy the exact same `Dockerfile` image to **AWS App Runner** paired with RDS PostgreSQL 16 (via an App Runner VPC Connector), Secrets Manager, and `eventbridge.tf` + `iam_policy.tf`:

- **Included subset**: `iam_policy.tf` (attached as the App Runner Instance Role), `eventbridge.tf` (pointing `webhook_base_url` at the App Runner service URL), RDS PostgreSQL 16 + VPC Connector, and Secrets Manager.
- **Important 120s HTTP Timeout Caveat**: AWS App Runner enforces a **fixed 120-second HTTP request timeout** that cannot be increased. While standard REST endpoints and small AWS estate crawls finish well under 120 seconds, large multi-account `/api/crawl/stream` or `/api/observe/stream` SSE streams can exceed 120 seconds and be terminated by App Runner. For production estates or long-running SSE streams, use the ECS Fargate + ALB topology (`alb_idle_timeout = 300`, configurable up to 4000s).
