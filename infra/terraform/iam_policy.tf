# -----------------------------------------------------------------------------
# ECS Task Execution Role (pulls container image, writes logs, reads secrets)
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "ecs_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ecs_task_execution" {
  name               = "${local.name_prefix}-ecs-execution-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume_role.json
}

resource "aws_iam_role_policy_attachment" "ecs_execution_managed" {
  role       = aws_iam_role.ecs_task_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "ecs_execution_secrets" {
  statement {
    sid    = "ReadTruvanAISecrets"
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
    ]
    resources = [
      aws_secretsmanager_secret.database_url.arn,
      aws_secretsmanager_secret.gemini_api_key.arn,
      aws_secretsmanager_secret.eventbridge_secret.arn,
      aws_secretsmanager_secret.action_token.arn,
    ]
  }
}

resource "aws_iam_role_policy" "ecs_execution_secrets" {
  name   = "${local.name_prefix}-ecs-execution-secrets"
  role   = aws_iam_role.ecs_task_execution.id
  policy = data.aws_iam_policy_document.ecs_execution_secrets.json
}

# -----------------------------------------------------------------------------
# Published Least-Privilege ECS Task Role Policy for TruvanAI Crawler & Agents
# -----------------------------------------------------------------------------

resource "aws_iam_role" "ecs_task" {
  name               = "${local.name_prefix}-ecs-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume_role.json
}

data "aws_iam_policy_document" "truvanai_crawler_least_privilege" {
  # 1. Identity attribution: resolve AWS account ID for ARN construction & audit provenance.
  statement {
    sid       = "AccountIdentityAttribution"
    effect    = "Allow"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }

  # 2. S3 AI Estate Bucket (read-only): read workload manifests, model cards, guardrails,
  #    OpenAPI tool specs, agent session snapshots, and OTel trace exports.
  statement {
    sid    = "ReadS3AIEstateArtifacts"
    effect = "Allow"
    actions = [
      "s3:ListBucket",
      "s3:GetObject",
    ]
    resources = [
      "arn:aws:s3:::${local.s3_bucket}",
      "arn:aws:s3:::${local.s3_bucket}/*",
    ]
  }

  # 3. SSM Parameter Store (read-only, path-scoped): discover `/truvanai/ai-workloads/*`
  #    runtime configs and detect model/monitoring/IAM configuration drift.
  statement {
    sid    = "ReadSSMWorkloadParameters"
    effect = "Allow"
    actions = [
      "ssm:GetParametersByPath",
      "ssm:GetParameter",
    ]
    resources = [
      "arn:aws:ssm:${var.aws_region}:${data.aws_caller_identity.current.account_id}:parameter/truvanai/ai-workloads",
      "arn:aws:ssm:${var.aws_region}:${data.aws_caller_identity.current.account_id}:parameter/truvanai/ai-workloads/*",
    ]
  }

  # 4. CloudWatch Logs (read-only): inspect runtime log groups for telemetry recency
  #    and shadow AI SDK/endpoint call patterns.
  statement {
    sid    = "ReadCloudWatchLogsForDiscovery"
    effect = "Allow"
    actions = [
      "logs:DescribeLogGroups",
      "logs:DescribeLogStreams",
      "logs:GetLogEvents",
      "logs:FilterLogEvents",
    ]
    resources = ["*"]
  }

  # 5. Amazon Bedrock & Bedrock Agents (read-only): inventory live agents, action groups,
  #    knowledge bases, guardrails, and foundation models.
  statement {
    sid    = "DiscoverBedrockResources"
    effect = "Allow"
    actions = [
      "bedrock:ListFoundationModels",
      "bedrock:ListGuardrails",
      "bedrock:ListInferenceProfiles",
      "bedrock-agent:ListAgents",
      "bedrock-agent:GetAgent",
      "bedrock-agent:ListAgentActionGroups",
      "bedrock-agent:ListKnowledgeBases",
    ]
    resources = ["*"]
  }

  # 6. Amazon SageMaker (read-only): inventory live inference endpoints, notebooks, and domains.
  statement {
    sid    = "DiscoverSageMakerResources"
    effect = "Allow"
    actions = [
      "sagemaker:ListEndpoints",
      "sagemaker:DescribeEndpoint",
      "sagemaker:ListNotebookInstances",
      "sagemaker:ListDomains",
    ]
    resources = ["*"]
  }

  # 7. AWS Lambda (read-only): inventory AI/agent Lambda functions, env hints, code/layers, and tags.
  statement {
    sid    = "DiscoverLambdaAIWorkloads"
    effect = "Allow"
    actions = [
      "lambda:ListFunctions",
      "lambda:GetFunction",
      "lambda:GetFunctionConfiguration",
      "lambda:GetLayerVersion",
      "lambda:GetLayerVersionByArn",
      "lambda:ListTags",
    ]
    resources = ["*"]
  }

  # 8. IAM Principal Inspection (read-only): detect roles/policies granted Bedrock or
  #    SageMaker invocation permissions for shadow AI attribution.
  statement {
    sid    = "DiscoverIAMAIPrincipals"
    effect = "Allow"
    actions = [
      "iam:ListRoles",
      "iam:ListAttachedRolePolicies",
      "iam:ListRolePolicies",
      "iam:GetRolePolicy",
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
    ]
    resources = ["*"]
  }

  # 9. ECS & Step Functions (read-only): detect containerized LLM runtimes (vLLM, Ollama,
  #    LangChain) and Step Functions agent orchestration workflows.
  statement {
    sid    = "DiscoverECSAndStepFunctionsAI"
    effect = "Allow"
    actions = [
      "ecs:ListClusters",
      "ecs:ListServices",
      "ecs:DescribeServices",
      "ecs:ListTaskDefinitions",
      "ecs:DescribeTaskDefinition",
      "states:ListStateMachines",
      "states:DescribeStateMachine",
    ]
    resources = ["*"]
  }

  # 10. API Gateway (read-only): detect HTTP/REST proxy integrations targeting external LLM APIs.
  statement {
    sid    = "DiscoverAPIGatewayLLMProxies"
    effect = "Allow"
    actions = [
      "apigateway:GET",
      "apigatewayv2:GET",
    ]
    resources = ["*"]
  }

  # 11. CloudTrail (read-only): optional LookupEvents poller for InvokeModel/Converse/CreateAgent.
  statement {
    sid       = "ReadCloudTrailAIEvents"
    effect    = "Allow"
    actions   = ["cloudtrail:LookupEvents"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "truvanai_crawler_least_privilege" {
  name        = "${local.name_prefix}-crawler-least-privilege"
  description = "Least-privilege read-only discovery policy for TruvanAI AI governance crawler."
  policy      = data.aws_iam_policy_document.truvanai_crawler_least_privilege.json
}

resource "aws_iam_role_policy_attachment" "ecs_task_crawler" {
  role       = aws_iam_role.ecs_task.name
  policy_arn = aws_iam_policy.truvanai_crawler_least_privilege.arn
}
