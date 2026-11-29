# -----------------------------------------------------------------------------
# EventBridge SQS Dead-Letter Queue (DLQ) for failed webhook deliveries
# -----------------------------------------------------------------------------

resource "aws_sqs_queue" "eventbridge_dlq" {
  name                      = "${local.name_prefix}-eventbridge-dlq"
  message_retention_seconds = 1209600 # 14 days
  sqs_managed_sse_enabled   = true
}

data "aws_iam_policy_document" "eventbridge_dlq_policy" {
  statement {
    sid     = "AllowEventBridgeSendToDLQ"
    effect  = "Allow"
    actions = ["sqs:SendMessage"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    resources = [aws_sqs_queue.eventbridge_dlq.arn]

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.ai_governance_watch.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "eventbridge_dlq" {
  queue_url = aws_sqs_queue.eventbridge_dlq.id
  policy    = data.aws_iam_policy_document.eventbridge_dlq_policy.json
}

# -----------------------------------------------------------------------------
# EventBridge Connection (API Key header: X-TruvanAI-EventBridge-Secret)
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_event_connection" "truvanai_webhook" {
  name               = "truvanai-webhook-connection"
  description        = "TruvanAI API key connection for real-time EventBridge governance webhooks."
  authorization_type = "API_KEY"

  auth_parameters {
    api_key {
      key   = "X-TruvanAI-EventBridge-Secret"
      value = var.eventbridge_secret
    }
  }
}

# -----------------------------------------------------------------------------
# EventBridge API Destination (POST /api/events/aws-eventbridge)
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_event_api_destination" "truvanai_webhook" {
  name                             = "truvanai-webhook-destination"
  description                      = "TruvanAI webhook API destination for real-time AI governance CloudTrail events."
  invocation_endpoint              = "${trimsuffix(local.effective_webhook_base_url, "/")}/api/events/aws-eventbridge"
  http_method                      = "POST"
  invocation_rate_limit_per_second = 10
  connection_arn                   = aws_cloudwatch_event_connection.truvanai_webhook.arn
}

# -----------------------------------------------------------------------------
# IAM Role allowing EventBridge Rule to invoke the API Destination
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "eventbridge_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "eventbridge_invoke_destination" {
  name               = "${local.name_prefix}-eventbridge-invoke-role"
  assume_role_policy = data.aws_iam_policy_document.eventbridge_assume.json
}

data "aws_iam_policy_document" "eventbridge_invoke_destination" {
  statement {
    effect    = "Allow"
    actions   = ["events:InvokeApiDestination"]
    resources = [aws_cloudwatch_event_api_destination.truvanai_webhook.arn]
  }
}

resource "aws_iam_role_policy" "eventbridge_invoke_destination" {
  name   = "${local.name_prefix}-eventbridge-invoke-policy"
  role   = aws_iam_role.eventbridge_invoke_destination.id
  policy = data.aws_iam_policy_document.eventbridge_invoke_destination.json
}

# -----------------------------------------------------------------------------
# EventBridge Rule + Target with RetryPolicy & SQS DLQ
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "ai_governance_watch" {
  name        = "truvanai-ai-governance-watch"
  description = "TruvanAI real-time AI governance watcher for Bedrock, SageMaker, Lambda, SSM, Step Functions, ECS, and IAM CloudTrail API calls."
  state       = "ENABLED"

  event_pattern = jsonencode({
    source = [
      "aws.bedrock",
      "aws.sagemaker",
      "aws.lambda",
      "aws.ssm",
      "aws.states",
      "aws.ecs",
      "aws.iam",
    ]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = [
        "AttachRolePolicy",
        "Converse",
        "CreateAgent",
        "CreateEndpoint",
        "CreateFunction20150331",
        "CreateGuardrail",
        "CreateKnowledgeBase",
        "CreateStateMachine",
        "DeleteAgent",
        "InvokeModel",
        "PutParameter",
        "PutRolePolicy",
        "RegisterTaskDefinition",
        "UpdateAgent",
        "UpdateFunctionConfiguration20150331",
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "truvanai_webhook" {
  rule      = aws_cloudwatch_event_rule.ai_governance_watch.name
  target_id = "truvanai-governance-target"
  arn       = aws_cloudwatch_event_api_destination.truvanai_webhook.arn
  role_arn  = aws_iam_role.eventbridge_invoke_destination.arn

  retry_policy {
    maximum_retry_attempts       = 3
    maximum_event_age_in_seconds = 3600
  }

  dead_letter_config {
    arn = aws_sqs_queue.eventbridge_dlq.arn
  }
}
