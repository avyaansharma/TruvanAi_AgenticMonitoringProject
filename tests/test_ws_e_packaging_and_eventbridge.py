"""WS-E TDD tests: EventBridge API Destination/DLQ/RetryPolicy, Docker/Compose, Terraform IaC, and CI."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from botocore.exceptions import ClientError

from backend.aws.eventbridge_trigger import (
    EVENTBRIDGE_RULE_NAME,
    ensure_eventbridge_rule,
)
from backend.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeEventsClient:
    """Fake EventBridge client recording rule, connection, API destination, and target calls."""

    def __init__(
        self,
        *,
        already_exists: bool = False,
        failed_entry_count: int = 0,
    ) -> None:
        self.already_exists = already_exists
        self.failed_entry_count = failed_entry_count
        self.put_rule_calls: List[Dict[str, Any]] = []
        self.create_connection_calls: List[Dict[str, Any]] = []
        self.update_connection_calls: List[Dict[str, Any]] = []
        self.create_api_destination_calls: List[Dict[str, Any]] = []
        self.update_api_destination_calls: List[Dict[str, Any]] = []
        self.put_targets_calls: List[Dict[str, Any]] = []

    def put_rule(self, **kwargs: Any) -> Dict[str, Any]:
        self.put_rule_calls.append(kwargs)
        return {
            "RuleArn": f"arn:aws:events:ap-southeast-2:123456789012:rule/{kwargs['Name']}",
        }

    def create_connection(self, **kwargs: Any) -> Dict[str, Any]:
        self.create_connection_calls.append(kwargs)
        if self.already_exists:
            raise ClientError(
                {"Error": {"Code": "ResourceAlreadyExistsException", "Message": "Already exists"}},
                "CreateConnection",
            )
        return {
            "ConnectionArn": f"arn:aws:events:ap-southeast-2:123456789012:connection/{kwargs['Name']}/abc123",
        }

    def update_connection(self, **kwargs: Any) -> Dict[str, Any]:
        self.update_connection_calls.append(kwargs)
        return {
            "ConnectionArn": f"arn:aws:events:ap-southeast-2:123456789012:connection/{kwargs['Name']}/abc123",
        }

    def create_api_destination(self, **kwargs: Any) -> Dict[str, Any]:
        self.create_api_destination_calls.append(kwargs)
        if self.already_exists:
            raise ClientError(
                {"Error": {"Code": "ResourceAlreadyExistsException", "Message": "Already exists"}},
                "CreateApiDestination",
            )
        return {
            "ApiDestinationArn": f"arn:aws:events:ap-southeast-2:123456789012:api-destination/{kwargs['Name']}/def456",
        }

    def update_api_destination(self, **kwargs: Any) -> Dict[str, Any]:
        self.update_api_destination_calls.append(kwargs)
        return {
            "ApiDestinationArn": f"arn:aws:events:ap-southeast-2:123456789012:api-destination/{kwargs['Name']}/def456",
        }

    def put_targets(self, **kwargs: Any) -> Dict[str, Any]:
        self.put_targets_calls.append(kwargs)
        failed_entries = (
            [{"TargetId": "truvanai-governance-target", "ErrorCode": "InternalException"}]
            if self.failed_entry_count > 0
            else []
        )
        return {
            "FailedEntryCount": self.failed_entry_count,
            "FailedEntries": failed_entries,
        }


class _FakeEventsSession:
    def __init__(self, client: _FakeEventsClient) -> None:
        self.events_client = client

    def client(self, service_name: str, region_name: str = "") -> _FakeEventsClient:
        assert service_name == "events"
        return self.events_client


def test_config_supports_eventbridge_webhook_url_and_dlq_arn() -> None:
    cfg = Settings(
        truvanai_eventbridge_webhook_url="https://api.truvanai.example.com/api/events/aws-eventbridge",
        truvanai_eventbridge_dlq_arn="arn:aws:sqs:ap-southeast-2:123456789012:truvanai-eb-dlq",
    )
    assert cfg.truvanai_eventbridge_webhook_url == "https://api.truvanai.example.com/api/events/aws-eventbridge"
    assert cfg.truvanai_eventbridge_dlq_arn == "arn:aws:sqs:ap-southeast-2:123456789012:truvanai-eb-dlq"

    env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "TRUVANAI_EVENTBRIDGE_WEBHOOK_URL=" in env_example
    assert "TRUVANAI_EVENTBRIDGE_DLQ_ARN=" in env_example


def test_eventbridge_webhook_creates_connection_api_destination_retry_and_dlq() -> None:
    from backend.aws.eventbridge_trigger import (
        EVENTBRIDGE_API_DESTINATION_NAME,
        EVENTBRIDGE_CONNECTION_NAME,
    )

    assert EVENTBRIDGE_CONNECTION_NAME == "truvanai-webhook-connection"
    assert EVENTBRIDGE_API_DESTINATION_NAME == "truvanai-webhook-destination"

    cfg = Settings(
        aws_region="ap-southeast-2",
        truvanai_eventbridge_secret="super-secret-eb-token",
        truvanai_eventbridge_webhook_url="https://api.truvanai.example.com/api/events/aws-eventbridge",
        truvanai_eventbridge_dlq_arn="arn:aws:sqs:ap-southeast-2:123456789012:truvanai-eb-dlq",
        truvanai_eventbridge_role_arn="arn:aws:iam::123456789012:role/truvanai-eb-invoke-role",
    )
    fake_client = _FakeEventsClient()
    fake_sess = _FakeEventsSession(fake_client)

    res = ensure_eventbridge_rule(settings=cfg, boto_session=fake_sess)
    assert res["status"] == "enabled"
    assert res["rule_name"] == EVENTBRIDGE_RULE_NAME
    assert res["target_configured"] is True
    assert "api-destination/truvanai-webhook-destination" in res["target_arn"]
    assert res["warnings"] == []

    assert len(fake_client.create_connection_calls) == 1
    conn_call = fake_client.create_connection_calls[0]
    assert conn_call["Name"] == EVENTBRIDGE_CONNECTION_NAME
    assert conn_call["AuthorizationType"] == "API_KEY"
    api_key_params = conn_call["AuthParameters"]["ApiKeyAuthParameters"]
    assert api_key_params["ApiKeyName"] == "X-TruvanAI-EventBridge-Secret"
    assert api_key_params["ApiKeyValue"] == "super-secret-eb-token"

    assert len(fake_client.create_api_destination_calls) == 1
    dest_call = fake_client.create_api_destination_calls[0]
    assert dest_call["Name"] == EVENTBRIDGE_API_DESTINATION_NAME
    assert dest_call["InvocationEndpoint"] == "https://api.truvanai.example.com/api/events/aws-eventbridge"
    assert dest_call["HttpMethod"] == "POST"
    assert dest_call["InvocationRateLimitPerSecond"] == 10

    assert len(fake_client.put_targets_calls) == 1
    target_spec = fake_client.put_targets_calls[0]["Targets"][0]
    assert target_spec["Arn"] == res["target_arn"]
    assert target_spec["RoleArn"] == "arn:aws:iam::123456789012:role/truvanai-eb-invoke-role"
    assert target_spec["RetryPolicy"] == {
        "MaximumRetryAttempts": 3,
        "MaximumEventAgeInSeconds": 3600,
    }
    assert target_spec["DeadLetterConfig"] == {
        "Arn": "arn:aws:sqs:ap-southeast-2:123456789012:truvanai-eb-dlq",
    }


def test_eventbridge_webhook_updates_existing_connection_and_destination_idempotently() -> None:
    cfg = Settings(
        aws_region="ap-southeast-2",
        truvanai_eventbridge_secret="rotated-secret",
        truvanai_eventbridge_webhook_url="https://api.truvanai.example.com/api/events/aws-eventbridge",
    )
    fake_client = _FakeEventsClient(already_exists=True)
    fake_sess = _FakeEventsSession(fake_client)

    res = ensure_eventbridge_rule(settings=cfg, boto_session=fake_sess)
    assert res["status"] == "enabled"
    assert res["target_configured"] is True
    assert len(fake_client.update_connection_calls) == 1
    assert len(fake_client.update_api_destination_calls) == 1
    target_spec = fake_client.put_targets_calls[0]["Targets"][0]
    assert target_spec["RetryPolicy"] == {
        "MaximumRetryAttempts": 3,
        "MaximumEventAgeInSeconds": 3600,
    }
    assert "DeadLetterConfig" not in target_spec


def test_eventbridge_put_targets_warns_on_failed_entry_count() -> None:
    cfg = Settings(
        aws_region="ap-southeast-2",
        truvanai_eventbridge_target_arn="arn:aws:sqs:ap-southeast-2:123456789012:truvanai-events",
    )
    fake_client = _FakeEventsClient(failed_entry_count=1)
    fake_sess = _FakeEventsSession(fake_client)

    res = ensure_eventbridge_rule(settings=cfg, boto_session=fake_sess)
    assert res["status"] == "enabled"
    assert res["target_configured"] is False
    assert any("FailedEntryCount" in w or "failed" in w.lower() for w in res["warnings"])


def test_dockerfile_multistage_non_root_and_healthcheck() -> None:
    dockerfile = REPO_ROOT / "Dockerfile"
    assert dockerfile.exists(), "Dockerfile is missing"
    content = dockerfile.read_text(encoding="utf-8")

    from_lines = [line.strip() for line in content.splitlines() if line.strip().upper().startswith("FROM ")]
    assert len(from_lines) >= 2, "Dockerfile must be multi-stage (at least 2 FROM instructions)"
    assert any("python:3.11-slim" in line for line in from_lines)
    assert "USER truvanai" in content
    assert "HEALTHCHECK" in content
    assert "/api/live" in content
    assert "scripts/migrate.py" in content
    assert "alembic.ini" in content


def test_dockerignore_excludes_sensitive_and_dev_paths() -> None:
    dockerignore = REPO_ROOT / ".dockerignore"
    assert dockerignore.exists(), ".dockerignore is missing"
    lines = {line.strip() for line in dockerignore.read_text(encoding="utf-8").splitlines() if line.strip()}
    for required in (".env", ".venv", "frontend/node_modules", ".git", ".pytest_cache", "tests", "docs", "__pycache__"):
        assert required in lines, f"{required} must be excluded in .dockerignore"


def test_docker_compose_defines_postgres16_migrate_and_api() -> None:
    compose = REPO_ROOT / "docker-compose.yml"
    assert compose.exists(), "docker-compose.yml is missing"
    content = compose.read_text(encoding="utf-8")
    assert "postgres:16" in content
    assert "pg_isready" in content
    assert "migrate:" in content
    assert "scripts/migrate.py" in content
    assert "api:" in content
    assert "uvicorn" in content and "backend.api.main:app" in content
    assert "TRUVANAI_AUTO_MIGRATE" in content


def test_ci_workflow_has_backend_postgres16_frontend_and_docker_jobs() -> None:
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    assert ci_path.exists(), ".github/workflows/ci.yml is missing"
    content = ci_path.read_text(encoding="utf-8")

    assert "postgres:16" in content
    assert "ruff check backend tests scripts" in content
    assert "python scripts/migrate.py" in content
    assert "TEST_DATABASE_URL" in content
    assert "pytest -v" in content
    assert "npm ci" in content
    assert "npm run typecheck" in content
    assert "npm test" in content
    assert "npm run build" in content
    assert "docker build -t truvanai-api:ci ." in content

    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "ruff>=" in pyproject


def test_terraform_iac_files_exist_and_have_balanced_hcl_and_required_resources() -> None:
    tf_dir = REPO_ROOT / "infra" / "terraform"
    expected_files = [
        "main.tf",
        "variables.tf",
        "iam_policy.tf",
        "eventbridge.tf",
        "outputs.tf",
        "README.md",
    ]
    for fname in expected_files:
        fpath = tf_dir / fname
        assert fpath.exists(), f"Missing Terraform file: {fpath}"
        text = fpath.read_text(encoding="utf-8")
        assert len(text.strip()) > 0
        if fname.endswith(".tf"):
            assert text.count("{") == text.count("}"), f"Unbalanced braces in {fname}"

    main_tf = (tf_dir / "main.tf").read_text(encoding="utf-8")
    vars_tf = (tf_dir / "variables.tf").read_text(encoding="utf-8")
    assert "rds.force_ssl" in main_tf
    assert "engine_version" in main_tf and ('"16' in main_tf or '"16' in vars_tf)
    assert "var.alb_idle_timeout" in main_tf
    assert "aws_ecs_service" in main_tf
    assert "aws_secretsmanager_secret" in main_tf

    assert 'variable "alb_idle_timeout"' in vars_tf
    assert "300" in vars_tf

    iam_tf = (tf_dir / "iam_policy.tf").read_text(encoding="utf-8")
    for perm in (
        "sts:GetCallerIdentity",
        "s3:GetObject",
        "ssm:GetParametersByPath",
        "logs:FilterLogEvents",
        "bedrock-agent:ListAgents",
        "sagemaker:ListEndpoints",
        "lambda:ListFunctions",
        "cloudtrail:LookupEvents",
    ):
        assert perm in iam_tf, f"Missing least-privilege permission {perm} in iam_policy.tf"

    eb_tf = (tf_dir / "eventbridge.tf").read_text(encoding="utf-8")
    assert "aws_cloudwatch_event_connection" in eb_tf
    assert "aws_cloudwatch_event_api_destination" in eb_tf
    assert "X-TruvanAI-EventBridge-Secret" in eb_tf
    assert "aws_sqs_queue" in eb_tf
    assert "dead_letter_config" in eb_tf
    assert "retry_policy" in eb_tf

    readme_tf = (tf_dir / "README.md").read_text(encoding="utf-8")
    assert "App Runner" in readme_tf
    assert "120" in readme_tf
