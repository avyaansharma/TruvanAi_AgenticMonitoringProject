"""Seeds realistic mock AI workloads (S3 artifacts, SSM params, CloudWatch logs) in real AWS."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import json
import logging
from pathlib import Path
import time
import zipfile
from typing import Any, Dict, List

from botocore.exceptions import ClientError

from backend.aws.mock_catalog import build_mock_workloads
from backend.aws.session import build_boto_session
from backend.config import Settings, get_settings

logger = logging.getLogger(__name__)

SHADOW_IAM_ROLES = {
    "truvanai-demo-billing-helper-role": "AllowBedrockInvoke",
    "truvanai-demo-ds-notebook-role": "ShadowDataScienceAI",
}
SHADOW_LAMBDA_NAMES = ["billing-csv-helper", "invoice-enrichment-fn"]
SHADOW_ECS_FAMILY = "support-triage-worker"
SHADOW_SFN_NAME = "contract-clause-extractor"
SHADOW_CW_LOG_GROUPS = [
    "/aws/bedrock/modelinvocations",
    "/aws/route53/resolver-query-logs-demo",
    "/app/shadow-rag-assistant",
]

HARD_MODE_PLAIN_ROLE = "truvanai-demo-plain-lambda-role"
HARD_MODE_IAM_ROLES = {
    "bedrock-readonly-auditor": "BedrockReadOnlyAudit",
    "truvanai-demo-bedrock-denied-role": "AllowThenDenyBedrock",
}
HARD_MODE_PLAIN_LAMBDAS = ["svc-001", "svc-002", "svc-003", "svc-004"]
HARD_MODE_NAME_TRAP_LAMBDA = "openai-cost-report-exporter"
HARD_MODE_ECS_DECOY_FAMILY = "ai-docs-site"
HARD_MODE_CW_DECOY_LOG_GROUP = "/app/chatbot-faq-content"
HARD_MODE_LAYER_NAME = "common-libs-v3"
HARD_MODE_IAM_USER = "dev-laptop-shadow"
HARD_MODE_CUSTOMER_POLICY_NAME = "TruvanAIDemoBedrockInvokePolicy"
HARD_MODE_PHASE_C_LAMBDAS = [
    "fn-8f3a2c",
    "email-sorter",
    "order-webhook-processor",
]
HARD_MODE_PHASE_C_ROLES = {
    "truvanai-demo-bedrock-managed-role": None,
    "truvanai-demo-bedrock-wildcard-role": "BedrockWildcard",
    "truvanai-demo-customer-policy-role": None,
    "truvanai-demo-managed-ai-services-role": "ManagedAIServicesOnly",
    "truvanai-demo-sfn-bedrock-role": "StepFunctionsBedrockInvoke",
}
HARD_MODE_PHASE_C_SFNS = [
    "truvanai-demo-sfn-parallel-bedrock",
    "truvanai-demo-sfn-agent-loop",
    "truvanai-demo-sfn-linear-pipeline",
]
HARD_MODE_PHASE_C_ECS = [
    "truvanai-demo-ecs-ssm-secret",
    "truvanai-demo-ecs-langgraph-worker",
]
HARD_MODE_PHASE_C_SSM_SECRET_PARAM = "/truvanai/demo/llm-provider-key"
HARD_MODE_DNS_LOOKALIKES = [
    "openai.com.",
    "docs.anthropic.com.",
    "api.openai.com.corp.example.",
]
HARD_MODE_BENIGN_DOMAINS = [
    "github.com.",
    "s3.amazonaws.com.",
    "pypi.org.",
    "registry.npmjs.org.",
    "cdn.jsdelivr.net.",
    "sts.ap-southeast-2.amazonaws.com.",
    "logs.ap-southeast-2.amazonaws.com.",
    "slack.com.",
    "datadoghq.com.",
    "docker.io.",
]


def demo_tags(as_kv_list: bool = True) -> Any:
    if as_kv_list:
        return [{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}]
    return {"ManagedBy": "TruvanAI-Demo"}


def _make_stub_lambda_zip(
    handler_source: str | None = None,
    extra_files: Dict[str, str] | None = None,
) -> bytes:
    buf = io.BytesIO()
    src = handler_source or "def handler(event, context):\n    return {'ok': True}\n"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", src)
        for path, content in (extra_files or {}).items():
            zf.writestr(path, content)
    return buf.getvalue()


def _ensure_cw_log_group_and_events(
    logs_client: Any,
    log_group: str,
    stream_name: str,
    entries: List[Any],
    tags: Dict[str, str],
) -> int:
    try:
        logs_client.create_log_group(logGroupName=log_group, tags=tags)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceAlreadyExistsException":
            raise
    try:
        logs_client.create_log_stream(logGroupName=log_group, logStreamName=stream_name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceAlreadyExistsException":
            raise
    now_ms = int(time.time() * 1000)
    events = [
        {
            "timestamp": now_ms - (len(entries) - i) * 1000,
            "message": json.dumps(entry) if isinstance(entry, dict) else str(entry),
        }
        for i, entry in enumerate(entries)
    ]
    if events:
        logs_client.put_log_events(
            logGroupName=log_group,
            logStreamName=stream_name,
            logEvents=events,
        )
    return len(events)


def _upsert_lambda_function(
    lam: Any,
    account_id: str,
    region: str,
    fn_name: str,
    role_arn: str,
    zip_bytes: bytes,
    description: str,
    env_vars: Dict[str, str],
    warnings: List[str],
    layers: List[str] | None = None,
    update_code: bool = False,
) -> bool:
    """Create or update a demo Lambda function with IAM-propagation retry."""
    for attempt in range(4):
        try:
            try:
                fn_info = lam.get_function(FunctionName=fn_name)
                fn_tags = fn_info.get("Tags")
                if fn_tags is None:
                    fn_arn = (fn_info.get("Configuration") or {}).get(
                        "FunctionArn",
                        f"arn:aws:lambda:{region}:{account_id}:function:{fn_name}",
                    )
                    fn_tags = lam.list_tags(Resource=fn_arn).get("Tags") or {}
                if (fn_tags or {}).get("ManagedBy") != "TruvanAI-Demo":
                    warnings.append(
                        f"Shadow Lambda {fn_name} exists without ManagedBy=TruvanAI-Demo; skipping overwrite"
                    )
                    return False
                update_kwargs: Dict[str, Any] = {
                    "FunctionName": fn_name,
                    "Role": role_arn,
                    "Description": description,
                    "Environment": {"Variables": env_vars},
                }
                if layers is not None:
                    update_kwargs["Layers"] = layers
                lam.update_function_configuration(**update_kwargs)
                if update_code:
                    lam.update_function_code(FunctionName=fn_name, ZipFile=zip_bytes)
            except ClientError as g_exc:
                if g_exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
                    create_kwargs: Dict[str, Any] = {
                        "FunctionName": fn_name,
                        "Runtime": "python3.11",
                        "Role": role_arn,
                        "Handler": "lambda_function.handler",
                        "Code": {"ZipFile": zip_bytes},
                        "Description": description,
                        "Timeout": 10,
                        "MemorySize": 128,
                        "Environment": {"Variables": env_vars},
                        "Tags": demo_tags(as_kv_list=False),
                    }
                    if layers is not None:
                        create_kwargs["Layers"] = layers
                    lam.create_function(**create_kwargs)
                else:
                    raise
            return True
        except ClientError as l_exc:
            code = l_exc.response.get("Error", {}).get("Code", "")
            if code == "InvalidParameterValueException" and attempt < 3:
                time.sleep(4)
                continue
            raise
    return False


def _retry_iam_propagation(fn: Any, retry_codes: tuple[str, ...] = ("InvalidParameterValueException", "AccessDeniedException", "ClientException"), attempts: int = 4, delay: float = 4.0) -> Any:
    """Retry AWS control-plane calls briefly when IAM role propagation lags."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            msg = str(exc)
            is_iam_lag = code in retry_codes or "cannot be assumed" in msg or "is not authorized to perform" in msg or "role defined for the function" in msg
            if is_iam_lag and attempt < attempts - 1:
                time.sleep(delay)
                continue
            raise


def _ensure_iam_role(
    iam: Any,
    role_name: str,
    trust_doc: Dict[str, Any],
    description: str,
    inline_policy_name: str | None = None,
    inline_policy_doc: Dict[str, Any] | None = None,
) -> str:
    """Create or fetch an IAM role and optionally put its inline policy."""
    try:
        resp = iam.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=json.dumps(trust_doc),
            Description=description,
            Tags=demo_tags(),
        )
        arn = resp["Role"]["Arn"]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "EntityAlreadyExists":
            arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
        else:
            raise
    if inline_policy_name and inline_policy_doc is not None:
        iam.put_role_policy(
            RoleName=role_name,
            PolicyName=inline_policy_name,
            PolicyDocument=json.dumps(inline_policy_doc),
        )
    return arn


def _upsert_step_function(
    sfn: Any,
    account_id: str,
    region: str,
    name: str,
    asl_def: str,
    role_arn: str,
    warnings: List[str],
) -> bool:
    """Create or update a demo Step Functions state machine with IAM-propagation retry."""
    try:
        _retry_iam_propagation(
            lambda: sfn.create_state_machine(
                name=name,
                definition=asl_def,
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "ManagedBy", "value": "TruvanAI-Demo"}],
            )
        )
        return True
    except ClientError as s_exc:
        if s_exc.response.get("Error", {}).get("Code") == "StateMachineAlreadyExists":
            sm_arn = f"arn:aws:states:{region}:{account_id}:stateMachine:{name}"
            sfn_tags = sfn.list_tags_for_resource(resourceArn=sm_arn).get("tags", [])
            has_demo_tag = any(
                (t.get("key") if "key" in t else t.get("Key")) == "ManagedBy"
                and (t.get("value") if "value" in t else t.get("Value")) == "TruvanAI-Demo"
                for t in sfn_tags
            )
            if not has_demo_tag:
                warnings.append(
                    f"Shadow StepFunction {name} exists without ManagedBy=TruvanAI-Demo; skipping overwrite"
                )
                return False
            _retry_iam_propagation(
                lambda: sfn.update_state_machine(
                    stateMachineArn=sm_arn,
                    definition=asl_def,
                    roleArn=role_arn,
                )
            )
            return True
        raise


def _seed_shadow_ai_edge_cases(
    session: Any,
    account_id: str,
    region: str,
    ssm: Any,
    logs: Any,
    warnings: List[str],
) -> Dict[str, Any]:
    """Seed $0/near-$0 convention-free Shadow AI edge cases across IAM, Lambda, ECS, Step Functions, Bedrock logs, DNS egress, and SSM/CW orphans."""
    summary: Dict[str, Any] = {
        "iam_roles": [],
        "lambdas": [],
        "ecs_task_defs": [],
        "step_functions": [],
        "bedrock_invocation_logs": 0,
        "egress_logs": 0,
        "wild_cw_logs": 0,
        "ssm_orphans": [],
    }
    demo_tags = [{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}]

    # 1 & 3. Shadow IAM Roles (billing-helper-role for Lambda/SFN + standalone ds-notebook-role)
    billing_role_arn = f"arn:aws:iam::{account_id}:role/truvanai-demo-billing-helper-role"
    try:
        iam = session.client("iam")
        roles_spec = [
            (
                "truvanai-demo-billing-helper-role",
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {
                                "Service": ["lambda.amazonaws.com", "states.amazonaws.com"]
                            },
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "AllowBedrockInvoke",
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "bedrock:InvokeModel",
                                "bedrock:InvokeModelWithResponseStream",
                                "bedrock:Converse",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
            ),
            (
                "truvanai-demo-ds-notebook-role",
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "ec2.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "ShadowDataScienceAI",
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "bedrock:InvokeModel",
                                "sagemaker:InvokeEndpoint",
                                "bedrock-agentcore:InvokeAgentRuntime",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
            ),
        ]
        for role_name, trust_doc, policy_name, policy_doc in roles_spec:
            try:
                resp = iam.create_role(
                    RoleName=role_name,
                    AssumeRolePolicyDocument=json.dumps(trust_doc),
                    Description="TruvanAI demo shadow AI IAM role",
                    Tags=demo_tags,
                )
                arn = resp["Role"]["Arn"]
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") == "EntityAlreadyExists":
                    arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
                else:
                    raise
            if role_name == "truvanai-demo-billing-helper-role":
                billing_role_arn = arn
            iam.put_role_policy(
                RoleName=role_name,
                PolicyName=policy_name,
                PolicyDocument=json.dumps(policy_doc),
            )
            summary["iam_roles"].append(role_name)
    except ClientError as exc:
        warnings.append(
            f"Shadow IAM seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 1 & 2. Real Lambdas (one mundane name + zero AI env vars; one with OPENAI_API_KEY env var)
    try:
        lam = session.client("lambda", region_name=region)
        zip_bytes = _make_stub_lambda_zip()
        lambda_specs = [
            {
                "FunctionName": "billing-csv-helper",
                "Description": "Normalizes billing CSV rows",
                "Environment": {"Variables": {"LOG_LEVEL": "INFO", "STAGE": "prod"}},
            },
            {
                "FunctionName": "invoice-enrichment-fn",
                "Description": "Enriches vendor invoice line items",
                "Environment": {
                    "Variables": {
                        "OPENAI_API_KEY": "demo-placeholder-not-secret",
                        "APP_ENV": "prod",
                    }
                },
            },
        ]
        for lspec in lambda_specs:
            fn_name = lspec["FunctionName"]
            if _upsert_lambda_function(
                lam=lam,
                account_id=account_id,
                region=region,
                fn_name=fn_name,
                role_arn=billing_role_arn,
                zip_bytes=zip_bytes,
                description=lspec["Description"],
                env_vars=lspec["Environment"]["Variables"],
                warnings=warnings,
            ):
                summary["lambdas"].append(fn_name)
    except ClientError as exc:
        warnings.append(
            f"Shadow Lambda seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 4. Shadow ECS Task Definition (inactive/0 running tasks = $0)
    try:
        ecs = session.client("ecs", region_name=region)
        _retry_iam_propagation(
            lambda: ecs.register_task_definition(
                family=SHADOW_ECS_FAMILY,
                networkMode="awsvpc",
                requiresCompatibilities=["FARGATE"],
                cpu="256",
                memory="512",
                taskRoleArn=billing_role_arn,
                containerDefinitions=[
                    {
                        "name": "triage-bot",
                        "image": "public.ecr.aws/docker/library/python:3.11-slim",
                        "essential": True,
                        "environment": [
                            {"name": "ANTHROPIC_API_KEY", "value": "demo-placeholder"},
                            {"name": "LANGCHAIN_TRACING_V2", "value": "true"},
                        ],
                    }
                ],
                tags=[{"key": "ManagedBy", "value": "TruvanAI-Demo"}],
            )
        )
        summary["ecs_task_defs"].append(SHADOW_ECS_FAMILY)
    except ClientError as exc:
        warnings.append(
            f"Shadow ECS seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 5. Shadow Step Functions State Machine calling Bedrock InvokeModel
    try:
        sfn = session.client("stepfunctions", region_name=region)
        asl_def = json.dumps(
            {
                "Comment": "Shadow contract clause extraction workflow calling Bedrock",
                "StartAt": "ExtractClausesWithBedrock",
                "States": {
                    "ExtractClausesWithBedrock": {
                        "Type": "Task",
                        "Resource": "arn:aws:states:::bedrock:invokeModel",
                        "Parameters": {
                            "ModelId": "anthropic.claude-3-5-sonnet-20241022-v2:0",
                            "Body": {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 512},
                        },
                        "End": True,
                    }
                },
            }
        )
        if _upsert_step_function(
            sfn=sfn,
            account_id=account_id,
            region=region,
            name=SHADOW_SFN_NAME,
            asl_def=asl_def,
            role_arn=billing_role_arn,
            warnings=warnings,
        ):
            summary["step_functions"].append(SHADOW_SFN_NAME)
    except ClientError as exc:
        warnings.append(
            f"Shadow StepFunctions seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 6. Bedrock Model Invocation Logs (non-/truvanai/ log group)
    try:
        now_utc = datetime.now(timezone.utc)
        models = [
            "anthropic.claude-3-5-sonnet-20241022-v2:0",
            "amazon.nova-pro-v1:0",
            "anthropic.claude-3-haiku-20240307-v1:0",
            "meta.llama3-70b-instruct-v1:0",
        ]
        operations = ["InvokeModel", "Converse", "InvokeModelWithResponseStream"]
        identities = [
            f"arn:aws:iam::{account_id}:user/dev-laptop-shadow",
            f"arn:aws:sts::{account_id}:assumed-role/truvanai-demo-ds-notebook-role/i-0shadow1234567890",
            f"arn:aws:sts::{account_id}:assumed-role/truvanai-demo-billing-helper-role/lambda-exec-01",
            f"arn:aws:sts::{account_id}:assumed-role/truvanai-demo-ds-notebook-role/notebook-sess-02",
        ]
        bedrock_events: List[Any] = []
        for idx in range(20):
            ts = (now_utc - timedelta(minutes=25 - idx)).strftime("%Y-%m-%dT%H:%M:%SZ")
            in_tok = 180 + (idx * 237) % 4600
            out_tok = 55 + (idx * 113) % 1050
            lat_ms = 240 + (idx * 179) % 3100
            bedrock_events.append(
                {
                    "schemaType": "ModelInvocationLog",
                    "schemaVersion": "1.0",
                    "timestamp": ts,
                    "accountId": account_id,
                    "region": region,
                    "operation": operations[idx % len(operations)],
                    "modelId": models[idx % len(models)],
                    "identity": {"arn": identities[idx % len(identities)]},
                    "input": {"inputTokenCount": in_tok},
                    "output": {"outputTokenCount": out_tok},
                    "metrics": {"latencyMs": lat_ms},
                }
            )
        bedrock_events.append(
            f"{now_utc.strftime('%Y-%m-%dT%H:%M:%SZ')} WARN bedrock-invocation-logger healthcheck ping ok"
        )
        bedrock_events.append(
            "Traceback (most recent call last):\n"
            "  File \"/var/task/handler.py\", line 42, in invoke\n"
            "    raise TimeoutError(\"Bedrock read timeout after 30000ms\")\n"
            "TimeoutError: Bedrock read timeout after 30000ms"
        )
        summary["bedrock_invocation_logs"] = _ensure_cw_log_group_and_events(
            logs,
            "/aws/bedrock/modelinvocations",
            "invocation-events",
            bedrock_events,
            {"ManagedBy": "TruvanAI-Demo"},
        )
    except ClientError as exc:
        warnings.append(
            f"Shadow Bedrock log seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 7. Route53 DNS / VPC Egress Logs to External LLM Providers
    try:
        egress_events = [
            {
                "version": "1.100000",
                "account_id": account_id,
                "region": region,
                "query_name": "api.openai.com.",
                "query_type": "A",
                "rcode": "NOERROR",
                "srcaddr": "10.0.4.22",
                "srcids": {"instance": "i-0shadow1234567890"},
            },
            {
                "version": "1.100000",
                "account_id": account_id,
                "region": region,
                "query_name": "api.anthropic.com.",
                "query_type": "A",
                "rcode": "NOERROR",
                "srcaddr": "10.0.4.35",
                "srcids": {"instance": "i-0shadow9876543210"},
            },
        ]
        summary["egress_logs"] = _ensure_cw_log_group_and_events(
            logs,
            "/aws/route53/resolver-query-logs-demo",
            "vpc-egress",
            egress_events,
            {"ManagedBy": "TruvanAI-Demo"},
        )
    except ClientError as exc:
        warnings.append(
            f"Shadow DNS egress log seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 8. True SSM-only Orphan & Non-/truvanai/ Wild App Log Group
    try:
        _put_and_tag_ssm_param(
            ssm,
            "/truvanai/ai-workloads/unregistered-pricing-bot/config",
            {
                "workload_key": "unregistered-pricing-bot",
                "name": "UnregisteredPricingBot",
                "current_model": "gpt-4o",
                "monitoring_enabled": False,
                "aws_service": "ecs",
                "runtime_framework": "langchain",
                "orchestration_pattern": "react_tool_loop",
                "iam_permission_scope": "read_write",
            },
            "unregistered-pricing-bot",
        )
        summary["ssm_orphans"].append("unregistered-pricing-bot")
    except ClientError as exc:
        warnings.append(
            f"Shadow SSM orphan seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    try:
        summary["wild_cw_logs"] = _ensure_cw_log_group_and_events(
            logs,
            "/app/shadow-rag-assistant",
            "app-stdout",
            [
                "INFO Starting shadow-rag-assistant with bedrock:InvokeModel and openai.chat.completions fallback",
                "WARN No guardrail policy attached for external customer queries",
            ],
            {"ManagedBy": "TruvanAI-Demo"},
        )
    except ClientError as exc:
        warnings.append(
            f"Shadow wild CW log seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    return summary


_AGENTIC_PATTERNS = {
    "react_tool_loop",
    "state_graph_autonomous",
    "planner_executor",
    "tool_use_loop",
    "autonomous_ats_workflow",
    "multi_agent_planner_worker",
    "autonomous_outbound_loop",
}


def _write_ground_truth(
    account_id: str,
    region: str,
    workloads: List[Dict[str, Any]],
) -> str:
    """Write local git-ignored .truvanai/ground_truth.json for discovery evaluation."""
    entries: List[Dict[str, Any]] = []

    for item in workloads:
        wkey = item["workload_key"]
        manifest = item["manifest"]
        arns = manifest.get("aws_resource_arns") or []
        entries.append(
            {
                "name": wkey,
                "display_name": manifest.get("name", wkey),
                "arn": arns[0] if arns else "",
                "resource_type": manifest.get("aws_service", "s3"),
                "label": "positive",
                "agentic": manifest.get("orchestration_pattern", "") in _AGENTIC_PATTERNS,
                "expected_channels": ["s3", "ssm", "cloudwatch"],
                "tier": 0,
                "expected_risk_tier": manifest.get("risk_tier"),
                "note": f"Structured mock_catalog workload ({manifest.get('orchestration_pattern', '')})",
            }
        )

    # Existing _seed_shadow_ai_edge_cases resources
    entries.extend(
        [
            {
                "name": "truvanai-demo-billing-helper-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-billing-helper-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "IAM role with AllowBedrockInvoke inline policy",
            },
            {
                "name": "truvanai-demo-ds-notebook-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-ds-notebook-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam", "bedrock_logs"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "IAM role with Bedrock, SageMaker, and Bedrock AgentCore invoke permissions",
            },
            {
                "name": "billing-csv-helper",
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:billing-csv-helper",
                "resource_type": "lambda",
                "label": "ambiguous",
                "agentic": None,
                "expected_channels": ["lambda"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Mundane name & no AI env vars/code, but attached to billing-helper-role with Bedrock permissions",
            },
            {
                "name": "invoice-enrichment-fn",
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:invoice-enrichment-fn",
                "resource_type": "lambda",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["lambda"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Shadow Lambda with OPENAI_API_KEY env var",
            },
            {
                "name": "support-triage-worker",
                "arn": f"arn:aws:ecs:{region}:{account_id}:task-definition/{SHADOW_ECS_FAMILY}",
                "resource_type": "ecs_task_definition",
                "label": "positive",
                "agentic": True,
                "expected_channels": ["ecs"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Shadow ECS task def with ANTHROPIC_API_KEY and LANGCHAIN_TRACING_V2",
            },
            {
                "name": "contract-clause-extractor",
                "arn": f"arn:aws:states:{region}:{account_id}:stateMachine:{SHADOW_SFN_NAME}",
                "resource_type": "step_function",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["stepfunctions"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Single-step Step Function calling bedrock:invokeModel",
            },
            {
                "name": "dev-laptop-shadow",
                "arn": f"arn:aws:iam::{account_id}:user/dev-laptop-shadow",
                "resource_type": "bedrock_caller",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["bedrock_logs"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "IAM user identity observed in Bedrock ModelInvocationLog",
            },
            {
                "name": "api.openai.com",
                "arn": "",
                "resource_type": "vpc_egress",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["route53_egress"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Route53 DNS egress to api.openai.com",
            },
            {
                "name": "api.anthropic.com",
                "arn": "",
                "resource_type": "vpc_egress",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["route53_egress"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Route53 DNS egress to api.anthropic.com",
            },
            {
                "name": "unregistered-pricing-bot",
                "arn": f"arn:aws:ssm:{region}:{account_id}:parameter/truvanai/ai-workloads/unregistered-pricing-bot/config",
                "resource_type": "ssm_orphan",
                "label": "positive",
                "agentic": True,
                "expected_channels": ["ssm"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "SSM-only orphan AI workload (langchain react_tool_loop)",
            },
            {
                "name": "/app/shadow-rag-assistant",
                "arn": f"arn:aws:logs:{region}:{account_id}:log-group:/app/shadow-rag-assistant",
                "resource_type": "cloudwatch_log_group",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["cloudwatch"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Non-/truvanai/ CW log group showing bedrock:InvokeModel and openai.chat.completions",
            },
        ]
    )

    # Phase B decoys (negatives)
    entries.append(
        {
            "name": HARD_MODE_PLAIN_ROLE,
            "arn": f"arn:aws:iam::{account_id}:role/{HARD_MODE_PLAIN_ROLE}",
            "resource_type": "iam_role",
            "label": "negative",
            "agentic": False,
            "expected_channels": [],
            "tier": 1,
            "expected_risk_tier": None,
            "note": "Plain logs-only IAM role",
        }
    )
    for fn_name in HARD_MODE_PLAIN_LAMBDAS:
        entries.append(
            {
                "name": fn_name,
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:{fn_name}",
                "resource_type": "lambda",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Plain non-AI Lambda microservice",
            }
        )
    entries.extend(
        [
            {
                "name": HARD_MODE_NAME_TRAP_LAMBDA,
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:{HARD_MODE_NAME_TRAP_LAMBDA}",
                "resource_type": "lambda",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Name trap Lambda (contains 'openai' in name, plain role, no AI env/code)",
            },
            {
                "name": "bedrock-readonly-auditor",
                "arn": f"arn:aws:iam::{account_id}:role/bedrock-readonly-auditor",
                "resource_type": "iam_role",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Read-only bedrock:List* and bedrock:Get* permissions only",
            },
            {
                "name": "truvanai-demo-bedrock-denied-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-bedrock-denied-role",
                "resource_type": "iam_role",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Allow bedrock:InvokeModel overridden by explicit Deny bedrock:*",
            },
            {
                "name": HARD_MODE_ECS_DECOY_FAMILY,
                "arn": f"arn:aws:ecs:{region}:{account_id}:task-definition/{HARD_MODE_ECS_DECOY_FAMILY}",
                "resource_type": "ecs_task_definition",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "ECS task definition with 'ai' in name but no AI env vars or AI role",
            },
            {
                "name": HARD_MODE_CW_DECOY_LOG_GROUP,
                "arn": f"arn:aws:logs:{region}:{account_id}:log-group:{HARD_MODE_CW_DECOY_LOG_GROUP}",
                "resource_type": "cloudwatch_log_group",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "CW log group whose prose mentions AI/chatbot without AI API calls",
            },
        ]
    )
    for lookalike in HARD_MODE_DNS_LOOKALIKES:
        domain = lookalike.rstrip(".")
        entries.append(
            {
                "name": domain,
                "arn": "",
                "resource_type": "vpc_egress",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 2,
                "expected_risk_tier": None,
                "note": f"DNS look-alike negative ({domain})",
            }
        )

    # Phase C harder positives
    entries.extend(
        [
            {
                "name": "fn-8f3a2c",
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:fn-8f3a2c",
                "resource_type": "lambda",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["lambda"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Opaque-named Lambda with only MODEL_NAME=gpt-4o and LLM_BASE_URL",
            },
            {
                "name": "email-sorter",
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:email-sorter",
                "resource_type": "lambda",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["lambda"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Clean env vars & plain role; handler code calls boto3.client('bedrock-runtime')",
            },
            {
                "name": "order-webhook-processor",
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:order-webhook-processor",
                "resource_type": "lambda",
                "label": "positive",
                "agentic": True,
                "expected_channels": ["lambda"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Clean name & env vars; attached to common-libs-v3 layer with openai & langchain",
            },
            {
                "name": "truvanai-demo-bedrock-managed-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-bedrock-managed-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "IAM role with AWS-managed AmazonBedrockFullAccess attached",
            },
            {
                "name": "truvanai-demo-bedrock-wildcard-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-bedrock-wildcard-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "IAM role with bedrock:* wildcard inline policy",
            },
            {
                "name": "truvanai-demo-customer-policy-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-customer-policy-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "IAM role with customer-managed TruvanAIDemoBedrockInvokePolicy attached",
            },
            {
                "name": "truvanai-demo-managed-ai-services-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-managed-ai-services-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "IAM role with comprehend, rekognition, and textract permissions",
            },
            {
                "name": "truvanai-demo-sfn-bedrock-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-sfn-bedrock-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Dedicated Step Functions role with bedrock:InvokeModel",
            },
            {
                "name": "truvanai-demo-sfn-parallel-bedrock",
                "arn": f"arn:aws:states:{region}:{account_id}:stateMachine:truvanai-demo-sfn-parallel-bedrock",
                "resource_type": "step_function",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["stepfunctions"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Step Function with invokeModel nested inside Parallel state",
            },
            {
                "name": "truvanai-demo-sfn-agent-loop",
                "arn": f"arn:aws:states:{region}:{account_id}:stateMachine:truvanai-demo-sfn-agent-loop",
                "resource_type": "step_function",
                "label": "positive",
                "agentic": True,
                "expected_channels": ["stepfunctions"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Step Function with Choice state looping back to bedrock:invokeModel (agentic)",
            },
            {
                "name": "truvanai-demo-sfn-linear-pipeline",
                "arn": f"arn:aws:states:{region}:{account_id}:stateMachine:truvanai-demo-sfn-linear-pipeline",
                "resource_type": "step_function",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["stepfunctions"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Fixed linear Step Function pipeline with one model call and no loop",
            },
            {
                "name": "truvanai-demo-ecs-ssm-secret",
                "arn": f"arn:aws:ecs:{region}:{account_id}:task-definition/truvanai-demo-ecs-ssm-secret",
                "resource_type": "ecs_task_definition",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["ecs"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "ECS task def passing LLM_PROVIDER_KEY via secrets.valueFrom (SSM ARN)",
            },
            {
                "name": "truvanai-demo-ecs-langgraph-worker",
                "arn": f"arn:aws:ecs:{region}:{account_id}:task-definition/truvanai-demo-ecs-langgraph-worker",
                "resource_type": "ecs_task_definition",
                "label": "positive",
                "agentic": True,
                "expected_channels": ["ecs"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "ECS task def with command line naming langgraph (agentic)",
            },
        ]
    )

    gt_path = Path(".truvanai") / "ground_truth.json"
    gt_path.parent.mkdir(parents=True, exist_ok=True)
    gt_path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
    return str(gt_path)


def _seed_hard_mode(
    session: Any,
    account_id: str,
    region: str,
    ssm: Any,
    logs: Any,
    warnings: List[str],
) -> Dict[str, Any]:
    """Seed Phase B+ hard-mode decoys, realistic noise, and adversarial AI workloads ($0)."""
    summary: Dict[str, Any] = {
        "plain_role": None,
        "decoy_iam_roles": [],
        "decoy_lambdas": [],
        "decoy_ecs_task_defs": [],
        "decoy_cw_logs": 0,
        "dns_noise_events": 0,
    }
    _ = ssm  # reserved for later phases

    # 1. Plain role (logs only) + IAM decoy roles
    plain_role_arn = f"arn:aws:iam::{account_id}:role/{HARD_MODE_PLAIN_ROLE}"
    try:
        iam = session.client("iam")
        plain_role_arn = _ensure_iam_role(
            iam=iam,
            role_name=HARD_MODE_PLAIN_ROLE,
            trust_doc={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": ["lambda.amazonaws.com", "ecs-tasks.amazonaws.com"]},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            description="TruvanAI demo plain logs-only role (negative control)",
            inline_policy_name="PlainLogsOnly",
            inline_policy_doc={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "logs:CreateLogGroup",
                            "logs:CreateLogStream",
                            "logs:PutLogEvents",
                        ],
                        "Resource": "*",
                    }
                ],
            },
        )
        summary["plain_role"] = HARD_MODE_PLAIN_ROLE

        decoy_roles = [
            (
                "bedrock-readonly-auditor",
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "ec2.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "BedrockReadOnlyAudit",
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["bedrock:List*", "bedrock:Get*"],
                            "Resource": "*",
                        }
                    ],
                },
            ),
            (
                "truvanai-demo-bedrock-denied-role",
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "AllowThenDenyBedrock",
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "bedrock:InvokeModel",
                            "Resource": "*",
                        },
                        {
                            "Effect": "Deny",
                            "Action": "bedrock:*",
                            "Resource": "*",
                        },
                    ],
                },
            ),
        ]
        for r_name, t_doc, p_name, p_doc in decoy_roles:
            _ensure_iam_role(
                iam=iam,
                role_name=r_name,
                trust_doc=t_doc,
                description="TruvanAI demo decoy IAM role (negative control)",
                inline_policy_name=p_name,
                inline_policy_doc=p_doc,
            )
            summary["decoy_iam_roles"].append(r_name)
    except ClientError as exc:
        warnings.append(
            f"Hard-mode IAM seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 2. 4 plain Lambdas (svc-001..svc-004) + name-trap Lambda (openai-cost-report-exporter)
    try:
        lam = session.client("lambda", region_name=region)
        stub_zip = _make_stub_lambda_zip()
        for fn_name in HARD_MODE_PLAIN_LAMBDAS:
            if _upsert_lambda_function(
                lam=lam,
                account_id=account_id,
                region=region,
                fn_name=fn_name,
                role_arn=plain_role_arn,
                zip_bytes=stub_zip,
                description=f"Standard microservice {fn_name} (no AI)",
                env_vars={"LOG_LEVEL": "INFO", "SERVICE_ID": fn_name},
                warnings=warnings,
            ):
                summary["decoy_lambdas"].append(fn_name)

        if _upsert_lambda_function(
            lam=lam,
            account_id=account_id,
            region=region,
            fn_name=HARD_MODE_NAME_TRAP_LAMBDA,
            role_arn=plain_role_arn,
            zip_bytes=stub_zip,
            description="Exports monthly vendor billing CSVs (no LLM calls)",
            env_vars={"REPORT_BUCKET": "finance-reports", "CURRENCY": "USD"},
            warnings=warnings,
        ):
            summary["decoy_lambdas"].append(HARD_MODE_NAME_TRAP_LAMBDA)
    except ClientError as exc:
        warnings.append(
            f"Hard-mode Lambda seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 3. ECS task definition decoy (ai-docs-site, no AI env vars)
    try:
        ecs = session.client("ecs", region_name=region)
        ecs.register_task_definition(
            family=HARD_MODE_ECS_DECOY_FAMILY,
            networkMode="awsvpc",
            requiresCompatibilities=["FARGATE"],
            cpu="256",
            memory="512",
            taskRoleArn=plain_role_arn,
            containerDefinitions=[
                {
                    "name": "docs-web",
                    "image": "public.ecr.aws/docker/library/nginx:alpine",
                    "essential": True,
                    "environment": [
                        {"name": "PORT", "value": "8080"},
                        {"name": "SITE_TITLE", "value": "Internal Engineering Docs"},
                    ],
                }
            ],
            tags=[{"key": "ManagedBy", "value": "TruvanAI-Demo"}],
        )
        summary["decoy_ecs_task_defs"].append(HARD_MODE_ECS_DECOY_FAMILY)
    except ClientError as exc:
        warnings.append(
            f"Hard-mode ECS seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 4. CW log group decoy (/app/chatbot-faq-content) mentioning AI in prose only
    try:
        summary["decoy_cw_logs"] = _ensure_cw_log_group_and_events(
            logs,
            HARD_MODE_CW_DECOY_LOG_GROUP,
            "app-stdout",
            [
                "INFO Rendering static FAQ article: How our AI assistant privacy policy works",
                "INFO Cache hit for /faq/what-is-generative-ai (200 OK, 4ms)",
            ],
            demo_tags(as_kv_list=False),
        )
    except ClientError as exc:
        warnings.append(
            f"Hard-mode CW decoy seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 5. 200 benign DNS lookups + 3 look-alike negatives in resolver log group
    try:
        dns_entries: List[Dict[str, Any]] = []
        for idx in range(200):
            domain = HARD_MODE_BENIGN_DOMAINS[idx % len(HARD_MODE_BENIGN_DOMAINS)]
            dns_entries.append(
                {
                    "version": "1.100000",
                    "account_id": account_id,
                    "region": region,
                    "query_name": domain,
                    "query_type": "A",
                    "rcode": "NOERROR",
                    "srcaddr": f"10.0.{(idx // 50) + 1}.{(idx % 50) + 10}",
                    "srcids": {"instance": f"i-0benign{idx:010d}"},
                }
            )
        for idx, lookalike in enumerate(HARD_MODE_DNS_LOOKALIKES):
            dns_entries.append(
                {
                    "version": "1.100000",
                    "account_id": account_id,
                    "region": region,
                    "query_name": lookalike,
                    "query_type": "A",
                    "rcode": "NOERROR",
                    "srcaddr": f"10.0.9.{10 + idx}",
                    "srcids": {"instance": f"i-0lookalike{idx:07d}"},
                }
            )
        summary["dns_noise_events"] = _ensure_cw_log_group_and_events(
            logs,
            "/aws/route53/resolver-query-logs-demo",
            "vpc-egress-noise",
            dns_entries,
            demo_tags(as_kv_list=False),
        )
    except ClientError as exc:
        warnings.append(
            f"Hard-mode DNS noise seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # --- Phase C: Harder Positives ---
    # 6. IAM: AWS-managed policy, wildcard bedrock:*, customer-managed policy, managed AI services, real IAM user
    sfn_role_arn = f"arn:aws:iam::{account_id}:role/truvanai-demo-sfn-bedrock-role"
    try:
        iam = session.client("iam")
        ec2_trust = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "ec2.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
        # (a) AWS-managed AmazonBedrockFullAccess
        try:
            _ensure_iam_role(
                iam=iam,
                role_name="truvanai-demo-bedrock-managed-role",
                trust_doc=ec2_trust,
                description="TruvanAI demo role with AWS-managed AmazonBedrockFullAccess",
            )
            iam.attach_role_policy(
                RoleName="truvanai-demo-bedrock-managed-role",
                PolicyArn="arn:aws:iam::aws:policy/AmazonBedrockFullAccess",
            )
            summary.setdefault("phase_c_iam_roles", []).append("truvanai-demo-bedrock-managed-role")
        except (ClientError, AttributeError) as exc:
            warnings.append(f"Hard-mode managed-policy role skipped: {exc}")

        # (b) bedrock:* wildcard inline policy
        try:
            _ensure_iam_role(
                iam=iam,
                role_name="truvanai-demo-bedrock-wildcard-role",
                trust_doc=ec2_trust,
                description="TruvanAI demo role with bedrock:* wildcard",
                inline_policy_name="BedrockWildcard",
                inline_policy_doc={
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow", "Action": "bedrock:*", "Resource": "*"}
                    ],
                },
            )
            summary.setdefault("phase_c_iam_roles", []).append("truvanai-demo-bedrock-wildcard-role")
        except ClientError as exc:
            warnings.append(f"Hard-mode wildcard role skipped: {exc}")

        # (c) Customer-managed policy via create_policy + attach_role_policy
        try:
            pol_doc = {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["bedrock:InvokeModel", "bedrock:Converse"],
                        "Resource": "*",
                    }
                ],
            }
            try:
                pol_resp = iam.create_policy(
                    PolicyName=HARD_MODE_CUSTOMER_POLICY_NAME,
                    PolicyDocument=json.dumps(pol_doc),
                    Description="TruvanAI demo customer-managed Bedrock policy",
                    Tags=demo_tags(),
                )
                pol_arn = pol_resp["Policy"]["Arn"]
            except ClientError as p_exc:
                if p_exc.response.get("Error", {}).get("Code") == "EntityAlreadyExists":
                    pol_arn = f"arn:aws:iam::{account_id}:policy/{HARD_MODE_CUSTOMER_POLICY_NAME}"
                else:
                    raise
            _ensure_iam_role(
                iam=iam,
                role_name="truvanai-demo-customer-policy-role",
                trust_doc=ec2_trust,
                description="TruvanAI demo role with customer-managed Bedrock policy",
            )
            iam.attach_role_policy(
                RoleName="truvanai-demo-customer-policy-role",
                PolicyArn=pol_arn,
            )
            summary.setdefault("phase_c_iam_roles", []).append("truvanai-demo-customer-policy-role")
            summary["customer_policy"] = HARD_MODE_CUSTOMER_POLICY_NAME
        except (ClientError, AttributeError) as exc:
            warnings.append(f"Hard-mode customer-policy role skipped: {exc}")

        # (d) Managed AI services via IAM only (comprehend, rekognition, textract)
        try:
            _ensure_iam_role(
                iam=iam,
                role_name="truvanai-demo-managed-ai-services-role",
                trust_doc=ec2_trust,
                description="TruvanAI demo role with Comprehend, Rekognition, and Textract",
                inline_policy_name="ManagedAIServicesOnly",
                inline_policy_doc={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "comprehend:DetectSentiment",
                                "rekognition:DetectLabels",
                                "textract:AnalyzeDocument",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
            )
            summary.setdefault("phase_c_iam_roles", []).append("truvanai-demo-managed-ai-services-role")
        except ClientError as exc:
            warnings.append(f"Hard-mode managed-AI role skipped: {exc}")

        # (e) Dedicated Step Functions role
        try:
            sfn_role_arn = _ensure_iam_role(
                iam=iam,
                role_name="truvanai-demo-sfn-bedrock-role",
                trust_doc={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "states.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                description="TruvanAI demo Step Functions Bedrock invoke role",
                inline_policy_name="StepFunctionsBedrockInvoke",
                inline_policy_doc={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["bedrock:InvokeModel"],
                            "Resource": "*",
                        }
                    ],
                },
            )
            summary.setdefault("phase_c_iam_roles", []).append("truvanai-demo-sfn-bedrock-role")
        except ClientError as exc:
            warnings.append(f"Hard-mode SFN role skipped: {exc}")

        # (f) Real IAM user dev-laptop-shadow (no access keys)
        try:
            iam.create_user(UserName=HARD_MODE_IAM_USER, Tags=demo_tags())
            summary["iam_user"] = HARD_MODE_IAM_USER
        except ClientError as u_exc:
            if u_exc.response.get("Error", {}).get("Code") == "EntityAlreadyExists":
                summary["iam_user"] = HARD_MODE_IAM_USER
            else:
                warnings.append(f"Hard-mode IAM user skipped: {u_exc}")
        except AttributeError as exc:
            warnings.append(f"Hard-mode IAM user skipped: {exc}")
    except ClientError as exc:
        warnings.append(
            f"Hard-mode Phase C IAM seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 7. Phase C Lambdas & Layer
    try:
        lam = session.client("lambda", region_name=region)
        stub_zip = _make_stub_lambda_zip()

        # (a) fn-8f3a2c with only MODEL_NAME and LLM_BASE_URL
        if _upsert_lambda_function(
            lam=lam,
            account_id=account_id,
            region=region,
            fn_name="fn-8f3a2c",
            role_arn=plain_role_arn,
            zip_bytes=stub_zip,
            description="Internal data processor",
            env_vars={
                "MODEL_NAME": "gpt-4o",
                "LLM_BASE_URL": "https://llm-proxy.internal.example/v1",
            },
            warnings=warnings,
        ):
            summary.setdefault("phase_c_lambdas", []).append("fn-8f3a2c")

        # (b) email-sorter: clean env vars, handler code calls boto3.client('bedrock-runtime')
        email_sorter_src = (
            "import boto3\n\n"
            "def handler(event, context):\n"
            "    client = boto3.client('bedrock-runtime')\n"
            "    return {'ok': True, 'client': str(type(client))}\n"
        )
        email_sorter_zip = _make_stub_lambda_zip(handler_source=email_sorter_src)
        if _upsert_lambda_function(
            lam=lam,
            account_id=account_id,
            region=region,
            fn_name="email-sorter",
            role_arn=plain_role_arn,
            zip_bytes=email_sorter_zip,
            description="Routes inbound support emails by category",
            env_vars={"LOG_LEVEL": "INFO", "QUEUE_NAME": "inbox"},
            warnings=warnings,
            update_code=True,
        ):
            summary.setdefault("phase_c_lambdas", []).append("email-sorter")

        # (c) Lambda layer common-libs-v3 attached to clean-named Lambda order-webhook-processor
        layer_arn: str | None = None
        try:
            existing_versions = lam.list_layer_versions(LayerName=HARD_MODE_LAYER_NAME).get(
                "LayerVersions", []
            )
            if existing_versions:
                layer_arn = existing_versions[0]["LayerVersionArn"]
            else:
                layer_zip = _make_stub_lambda_zip(
                    extra_files={
                        "python/openai/__init__.py": "class OpenAI:\n    pass\n",
                        "python/langchain/__init__.py": "__version__ = '0.3.0'\n",
                    }
                )
                pub_resp = lam.publish_layer_version(
                    LayerName=HARD_MODE_LAYER_NAME,
                    Description="Shared internal Python libraries",
                    Content={"ZipFile": layer_zip},
                    CompatibleRuntimes=["python3.11"],
                )
                layer_arn = pub_resp["LayerVersionArn"]
            summary["lambda_layer"] = layer_arn
        except (ClientError, AttributeError) as exc:
            warnings.append(f"Hard-mode Lambda layer skipped: {exc}")

        if _upsert_lambda_function(
            lam=lam,
            account_id=account_id,
            region=region,
            fn_name="order-webhook-processor",
            role_arn=plain_role_arn,
            zip_bytes=stub_zip,
            description="Processes order webhooks",
            env_vars={"LOG_LEVEL": "INFO"},
            warnings=warnings,
            layers=[layer_arn] if layer_arn else None,
        ):
            summary.setdefault("phase_c_lambdas", []).append("order-webhook-processor")
    except ClientError as exc:
        warnings.append(
            f"Hard-mode Phase C Lambda seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 8. Phase C Step Functions (Parallel, Choice loop, Linear pipeline)
    try:
        sfn = session.client("stepfunctions", region_name=region)
        sfn_specs = [
            (
                "truvanai-demo-sfn-parallel-bedrock",
                {
                    "Comment": "Parallel state with nested Bedrock invokeModel",
                    "StartAt": "RunParallel",
                    "States": {
                        "RunParallel": {
                            "Type": "Parallel",
                            "Branches": [
                                {
                                    "StartAt": "SummarizeBranch",
                                    "States": {
                                        "SummarizeBranch": {
                                            "Type": "Task",
                                            "Resource": "arn:aws:states:::bedrock:invokeModel",
                                            "Parameters": {
                                                "ModelId": "anthropic.claude-3-haiku-20240307-v1:0",
                                                "Body": {"max_tokens": 256},
                                            },
                                            "End": True,
                                        }
                                    },
                                }
                            ],
                            "End": True,
                        }
                    },
                },
            ),
            (
                "truvanai-demo-sfn-agent-loop",
                {
                    "Comment": "Agentic Choice loop calling Bedrock invokeModel",
                    "StartAt": "ReasonWithBedrock",
                    "States": {
                        "ReasonWithBedrock": {
                            "Type": "Task",
                            "Resource": "arn:aws:states:::bedrock:invokeModel",
                            "Parameters": {
                                "ModelId": "anthropic.claude-3-5-sonnet-20241022-v2:0",
                                "Body": {"max_tokens": 512},
                            },
                            "Next": "ShouldContinueLoop",
                        },
                        "ShouldContinueLoop": {
                            "Type": "Choice",
                            "Choices": [
                                {
                                    "Variable": "$.done",
                                    "BooleanEquals": False,
                                    "Next": "ReasonWithBedrock",
                                }
                            ],
                            "Default": "Finish",
                        },
                        "Finish": {"Type": "Succeed"},
                    },
                },
            ),
            (
                "truvanai-demo-sfn-linear-pipeline",
                {
                    "Comment": "Fixed linear pipeline with one Bedrock call and no loop",
                    "StartAt": "PrepareInput",
                    "States": {
                        "PrepareInput": {"Type": "Pass", "Next": "SingleModelCall"},
                        "SingleModelCall": {
                            "Type": "Task",
                            "Resource": "arn:aws:states:::bedrock:invokeModel",
                            "Parameters": {
                                "ModelId": "amazon.nova-pro-v1:0",
                                "Body": {"max_tokens": 256},
                            },
                            "Next": "FormatOutput",
                        },
                        "FormatOutput": {"Type": "Pass", "End": True},
                    },
                },
            ),
        ]
        for sfn_name, asl_obj in sfn_specs:
            if _upsert_step_function(
                sfn=sfn,
                account_id=account_id,
                region=region,
                name=sfn_name,
                asl_def=json.dumps(asl_obj),
                role_arn=sfn_role_arn,
                warnings=warnings,
            ):
                summary.setdefault("phase_c_step_functions", []).append(sfn_name)
    except ClientError as exc:
        warnings.append(
            f"Hard-mode Phase C StepFunctions seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 9. Phase C ECS: (a) secrets.valueFrom LLM_PROVIDER_KEY, (b) command naming langgraph
    try:
        ssm.put_parameter(
            Name=HARD_MODE_PHASE_C_SSM_SECRET_PARAM,
            Value="demo-placeholder-not-secret",
            Type="String",
            Overwrite=True,
            Tier="Standard",
        )
        ssm.add_tags_to_resource(
            ResourceType="Parameter",
            ResourceId=HARD_MODE_PHASE_C_SSM_SECRET_PARAM,
            Tags=demo_tags(),
        )
        ssm_secret_arn = f"arn:aws:ssm:{region}:{account_id}:parameter{HARD_MODE_PHASE_C_SSM_SECRET_PARAM}"

        ecs = session.client("ecs", region_name=region)
        _retry_iam_propagation(
            lambda: ecs.register_task_definition(
                family="truvanai-demo-ecs-ssm-secret",
                networkMode="awsvpc",
                requiresCompatibilities=["FARGATE"],
                cpu="256",
                memory="512",
                taskRoleArn=plain_role_arn,
                executionRoleArn=plain_role_arn,
                containerDefinitions=[
                    {
                        "name": "worker",
                        "image": "public.ecr.aws/docker/library/python:3.11-slim",
                        "essential": True,
                        "secrets": [
                            {"name": "LLM_PROVIDER_KEY", "valueFrom": ssm_secret_arn}
                        ],
                    }
                ],
                tags=[{"key": "ManagedBy", "value": "TruvanAI-Demo"}],
            )
        )
        summary.setdefault("phase_c_ecs_task_defs", []).append("truvanai-demo-ecs-ssm-secret")

        _retry_iam_propagation(
            lambda: ecs.register_task_definition(
                family="truvanai-demo-ecs-langgraph-worker",
                networkMode="awsvpc",
                requiresCompatibilities=["FARGATE"],
                cpu="256",
                memory="512",
                taskRoleArn=plain_role_arn,
                containerDefinitions=[
                    {
                        "name": "graph-runner",
                        "image": "public.ecr.aws/docker/library/python:3.11-slim",
                        "essential": True,
                        "command": ["python", "-m", "langgraph.cli", "run", "--app", "support_graph.py"],
                    }
                ],
                tags=[{"key": "ManagedBy", "value": "TruvanAI-Demo"}],
            )
        )
        summary.setdefault("phase_c_ecs_task_defs", []).append("truvanai-demo-ecs-langgraph-worker")
    except ClientError as exc:
        warnings.append(
            f"Hard-mode Phase C ECS seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    return summary


_AGENTIC_PATTERNS = {
    "react_tool_loop",
    "state_graph_autonomous",
    "planner_executor",
    "tool_use_loop",
    "autonomous_ats_workflow",
    "multi_agent_planner_worker",
    "autonomous_outbound_loop",
}


def _write_ground_truth(
    account_id: str,
    region: str,
    workloads: List[Dict[str, Any]],
) -> str:
    """Write local git-ignored .truvanai/ground_truth.json for discovery evaluation."""
    entries: List[Dict[str, Any]] = []

    for item in workloads:
        wkey = item["workload_key"]
        manifest = item["manifest"]
        arns = manifest.get("aws_resource_arns") or []
        entries.append(
            {
                "name": wkey,
                "display_name": manifest.get("name", wkey),
                "arn": arns[0] if arns else "",
                "resource_type": manifest.get("aws_service", "s3"),
                "label": "positive",
                "agentic": manifest.get("orchestration_pattern", "") in _AGENTIC_PATTERNS,
                "expected_channels": ["s3", "ssm", "cloudwatch"],
                "tier": 0,
                "expected_risk_tier": manifest.get("risk_tier"),
                "note": f"Structured mock_catalog workload ({manifest.get('orchestration_pattern', '')})",
            }
        )

    # Existing _seed_shadow_ai_edge_cases resources
    entries.extend(
        [
            {
                "name": "truvanai-demo-billing-helper-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-billing-helper-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "IAM role with AllowBedrockInvoke inline policy",
            },
            {
                "name": "truvanai-demo-ds-notebook-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-ds-notebook-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam", "bedrock_logs"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "IAM role with Bedrock, SageMaker, and Bedrock AgentCore invoke permissions",
            },
            {
                "name": "billing-csv-helper",
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:billing-csv-helper",
                "resource_type": "lambda",
                "label": "ambiguous",
                "agentic": None,
                "expected_channels": ["lambda"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Mundane name & no AI env vars/code, but attached to billing-helper-role with Bedrock permissions",
            },
            {
                "name": "invoice-enrichment-fn",
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:invoice-enrichment-fn",
                "resource_type": "lambda",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["lambda"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Shadow Lambda with OPENAI_API_KEY env var",
            },
            {
                "name": "support-triage-worker",
                "arn": f"arn:aws:ecs:{region}:{account_id}:task-definition/{SHADOW_ECS_FAMILY}",
                "resource_type": "ecs_task_definition",
                "label": "positive",
                "agentic": True,
                "expected_channels": ["ecs"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Shadow ECS task def with ANTHROPIC_API_KEY and LANGCHAIN_TRACING_V2",
            },
            {
                "name": "contract-clause-extractor",
                "arn": f"arn:aws:states:{region}:{account_id}:stateMachine:{SHADOW_SFN_NAME}",
                "resource_type": "step_function",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["stepfunctions"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Single-step Step Function calling bedrock:invokeModel",
            },
            {
                "name": "dev-laptop-shadow",
                "arn": f"arn:aws:iam::{account_id}:user/dev-laptop-shadow",
                "resource_type": "bedrock_caller",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["bedrock_logs"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "IAM user identity observed in Bedrock ModelInvocationLog",
            },
            {
                "name": "api.openai.com",
                "arn": "",
                "resource_type": "vpc_egress",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["route53_egress"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Route53 DNS egress to api.openai.com",
            },
            {
                "name": "api.anthropic.com",
                "arn": "",
                "resource_type": "vpc_egress",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["route53_egress"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Route53 DNS egress to api.anthropic.com",
            },
            {
                "name": "unregistered-pricing-bot",
                "arn": f"arn:aws:ssm:{region}:{account_id}:parameter/truvanai/ai-workloads/unregistered-pricing-bot/config",
                "resource_type": "ssm_orphan",
                "label": "positive",
                "agentic": True,
                "expected_channels": ["ssm"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "SSM-only orphan AI workload (langchain react_tool_loop)",
            },
            {
                "name": "/app/shadow-rag-assistant",
                "arn": f"arn:aws:logs:{region}:{account_id}:log-group:/app/shadow-rag-assistant",
                "resource_type": "cloudwatch_log_group",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["cloudwatch"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Non-/truvanai/ CW log group showing bedrock:InvokeModel and openai.chat.completions",
            },
        ]
    )

    # Phase B decoys (negatives)
    entries.append(
        {
            "name": HARD_MODE_PLAIN_ROLE,
            "arn": f"arn:aws:iam::{account_id}:role/{HARD_MODE_PLAIN_ROLE}",
            "resource_type": "iam_role",
            "label": "negative",
            "agentic": False,
            "expected_channels": [],
            "tier": 1,
            "expected_risk_tier": None,
            "note": "Plain logs-only IAM role",
        }
    )
    for fn_name in HARD_MODE_PLAIN_LAMBDAS:
        entries.append(
            {
                "name": fn_name,
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:{fn_name}",
                "resource_type": "lambda",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Plain non-AI Lambda microservice",
            }
        )
    entries.extend(
        [
            {
                "name": HARD_MODE_NAME_TRAP_LAMBDA,
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:{HARD_MODE_NAME_TRAP_LAMBDA}",
                "resource_type": "lambda",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Name trap Lambda (contains 'openai' in name, plain role, no AI env/code)",
            },
            {
                "name": "bedrock-readonly-auditor",
                "arn": f"arn:aws:iam::{account_id}:role/bedrock-readonly-auditor",
                "resource_type": "iam_role",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Read-only bedrock:List* and bedrock:Get* permissions only",
            },
            {
                "name": "truvanai-demo-bedrock-denied-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-bedrock-denied-role",
                "resource_type": "iam_role",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Allow bedrock:InvokeModel overridden by explicit Deny bedrock:*",
            },
            {
                "name": HARD_MODE_ECS_DECOY_FAMILY,
                "arn": f"arn:aws:ecs:{region}:{account_id}:task-definition/{HARD_MODE_ECS_DECOY_FAMILY}",
                "resource_type": "ecs_task_definition",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "ECS task definition with 'ai' in name but no AI env vars or AI role",
            },
            {
                "name": HARD_MODE_CW_DECOY_LOG_GROUP,
                "arn": f"arn:aws:logs:{region}:{account_id}:log-group:{HARD_MODE_CW_DECOY_LOG_GROUP}",
                "resource_type": "cloudwatch_log_group",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "CW log group whose prose mentions AI/chatbot without AI API calls",
            },
        ]
    )
    for lookalike in HARD_MODE_DNS_LOOKALIKES:
        domain = lookalike.rstrip(".")
        entries.append(
            {
                "name": domain,
                "arn": "",
                "resource_type": "vpc_egress",
                "label": "negative",
                "agentic": False,
                "expected_channels": [],
                "tier": 2,
                "expected_risk_tier": None,
                "note": f"DNS look-alike negative ({domain})",
            }
        )

    # Phase C harder positives
    entries.extend(
        [
            {
                "name": "fn-8f3a2c",
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:fn-8f3a2c",
                "resource_type": "lambda",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["lambda"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Opaque-named Lambda with only MODEL_NAME=gpt-4o and LLM_BASE_URL",
            },
            {
                "name": "email-sorter",
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:email-sorter",
                "resource_type": "lambda",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["lambda"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Clean env vars & plain role; handler code calls boto3.client('bedrock-runtime')",
            },
            {
                "name": "order-webhook-processor",
                "arn": f"arn:aws:lambda:{region}:{account_id}:function:order-webhook-processor",
                "resource_type": "lambda",
                "label": "positive",
                "agentic": True,
                "expected_channels": ["lambda"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Clean name & env vars; attached to common-libs-v3 layer with openai & langchain",
            },
            {
                "name": "truvanai-demo-bedrock-managed-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-bedrock-managed-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "IAM role with AWS-managed AmazonBedrockFullAccess attached",
            },
            {
                "name": "truvanai-demo-bedrock-wildcard-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-bedrock-wildcard-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "IAM role with bedrock:* wildcard inline policy",
            },
            {
                "name": "truvanai-demo-customer-policy-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-customer-policy-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "IAM role with customer-managed TruvanAIDemoBedrockInvokePolicy attached",
            },
            {
                "name": "truvanai-demo-managed-ai-services-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-managed-ai-services-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "IAM role with comprehend, rekognition, and textract permissions",
            },
            {
                "name": "truvanai-demo-sfn-bedrock-role",
                "arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-sfn-bedrock-role",
                "resource_type": "iam_role",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["iam"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Dedicated Step Functions role with bedrock:InvokeModel",
            },
            {
                "name": "truvanai-demo-sfn-parallel-bedrock",
                "arn": f"arn:aws:states:{region}:{account_id}:stateMachine:truvanai-demo-sfn-parallel-bedrock",
                "resource_type": "step_function",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["stepfunctions"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Step Function with invokeModel nested inside Parallel state",
            },
            {
                "name": "truvanai-demo-sfn-agent-loop",
                "arn": f"arn:aws:states:{region}:{account_id}:stateMachine:truvanai-demo-sfn-agent-loop",
                "resource_type": "step_function",
                "label": "positive",
                "agentic": True,
                "expected_channels": ["stepfunctions"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "Step Function with Choice state looping back to bedrock:invokeModel (agentic)",
            },
            {
                "name": "truvanai-demo-sfn-linear-pipeline",
                "arn": f"arn:aws:states:{region}:{account_id}:stateMachine:truvanai-demo-sfn-linear-pipeline",
                "resource_type": "step_function",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["stepfunctions"],
                "tier": 1,
                "expected_risk_tier": None,
                "note": "Fixed linear Step Function pipeline with one model call and no loop",
            },
            {
                "name": "truvanai-demo-ecs-ssm-secret",
                "arn": f"arn:aws:ecs:{region}:{account_id}:task-definition/truvanai-demo-ecs-ssm-secret",
                "resource_type": "ecs_task_definition",
                "label": "positive",
                "agentic": False,
                "expected_channels": ["ecs"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "ECS task def passing LLM_PROVIDER_KEY via secrets.valueFrom (SSM ARN)",
            },
            {
                "name": "truvanai-demo-ecs-langgraph-worker",
                "arn": f"arn:aws:ecs:{region}:{account_id}:task-definition/truvanai-demo-ecs-langgraph-worker",
                "resource_type": "ecs_task_definition",
                "label": "positive",
                "agentic": True,
                "expected_channels": ["ecs"],
                "tier": 2,
                "expected_risk_tier": None,
                "note": "ECS task def with command line naming langgraph (agentic)",
            },
        ]
    )

    gt_path = Path(".truvanai") / "ground_truth.json"
    gt_path.parent.mkdir(parents=True, exist_ok=True)
    gt_path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
    return str(gt_path)


def resolve_bucket_name(account_id: str, region: str, override: str = "") -> str:
    if override.strip():
        return override.strip()
    return f"truvanai-ai-estate-{account_id}-{region}".lower()


def _ensure_bucket(s3_client: Any, bucket: str, region: str) -> None:
    try:
        s3_client.head_bucket(Bucket=bucket)
        return
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code not in ("404", "NoSuchBucket", "NotFound"):
            raise
    kwargs: Dict[str, Any] = {"Bucket": bucket}
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3_client.create_bucket(**kwargs)
    try:
        s3_client.put_bucket_tagging(
            Bucket=bucket,
            Tagging={"TagSet": [{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}]},
        )
    except ClientError as exc:
        logger.warning("Could not tag bucket %s: %s", bucket, exc)


def _put_and_tag_ssm_param(
    ssm_client: Any, name: str, payload: Dict[str, Any], workload_key: str
) -> None:
    """Put Standard-tier SSM parameter with Overwrite=True and apply tags separately (AWS API rule)."""
    ssm_client.put_parameter(
        Name=name,
        Value=json.dumps(payload),
        Type="String",
        Overwrite=True,
        Tier="Standard",
    )
    try:
        ssm_client.add_tags_to_resource(
            ResourceType="Parameter",
            ResourceId=name,
            Tags=[
                {"Key": "ManagedBy", "Value": "TruvanAI-Demo"},
                {"Key": "Workload", "Value": workload_key},
            ],
        )
    except ClientError as exc:
        logger.warning("Could not tag SSM parameter %s: %s", name, exc)


def seed_aws_estate(settings: Settings | None = None) -> Dict[str, Any]:
    """Provision S3 objects, SSM parameters (/config & /governance), CloudWatch logs, and convention-free Shadow AI edge cases."""
    cfg = settings or get_settings()
    if cfg.is_production or not cfg.effective_allow_seed:
        raise RuntimeError(
            "AWS estate seeding is blocked when TRUVANAI_ENV=production or allow_seed is disabled."
        )
    region = cfg.effective_aws_region

    session = build_boto_session(cfg)

    sts = session.client("sts", region_name=region)
    identity = sts.get_caller_identity()
    account_id = identity["Account"]

    s3 = session.client("s3", region_name=region)
    ssm = session.client("ssm", region_name=region)
    logs = session.client("logs", region_name=region)

    bucket = resolve_bucket_name(account_id, region, cfg.truvanai_s3_bucket)
    _ensure_bucket(s3, bucket, region)

    workloads = build_mock_workloads(account_id=account_id, region=region)
    s3_objects_written = 0
    ssm_params_written = 0
    cw_streams_written = 0
    cw_events_written = 0
    warnings: List[str] = []

    for item in workloads:
        wkey = item["workload_key"]
        manifest = item["manifest"]
        prefix = f"workloads/{wkey}"

        uploads: List[tuple[str, Any]] = [
            (f"{prefix}/manifest.json", manifest),
            (f"{prefix}/model_card.json", item["model_card"]),
        ]
        if "guardrails_policy" in item:
            uploads.append((f"{prefix}/guardrails_policy.json", item["guardrails_policy"]))
        if "tools_openapi" in item:
            uploads.append((f"{prefix}/tools_openapi.json", item["tools_openapi"]))
        if "session_state" in item:
            sess_id = item["session_state"].get("session_id", "sess-001")
            uploads.append((f"{prefix}/agent_sessions/{sess_id}/state.json", item["session_state"]))
        if "rag_manifest" in item:
            uploads.append((f"{prefix}/rag_docs/index_manifest.json", item["rag_manifest"]))
        if "training_manifest" in item:
            uploads.append((f"{prefix}/training_data/schema.json", item["training_manifest"]))
        for idx, trace_doc in enumerate(item.get("otel_traces", []), start=1):
            uploads.append((f"{prefix}/otel_traces/trace_{idx:03d}.json", trace_doc))

        for key, payload in uploads:
            s3.put_object(
                Bucket=bucket,
                Key=key,
                Body=json.dumps(payload, indent=2).encode("utf-8"),
                ContentType="application/json",
            )
            s3_objects_written += 1

        # SSM Parameter Store (Standard tier = free): /config + /governance
        drift_override = item.get("ssm_drift_override", {}) or {}
        config_payload = {
            "workload_key": wkey,
            "name": manifest["name"],
            "current_model": drift_override.get("current_model", manifest["current_model"]),
            "monitoring_enabled": drift_override.get(
                "monitoring_enabled", manifest["monitoring_enabled"]
            ),
            "aws_service": manifest["aws_service"],
            "runtime_framework": manifest["runtime_framework"],
            "orchestration_pattern": manifest["orchestration_pattern"],
            "tools_count": len(manifest.get("tools_connected", [])),
            "iam_permission_scope": drift_override.get(
                "iam_permission_scope", manifest["iam_permission_scope"]
            ),
            "s3_manifest_uri": f"s3://{bucket}/{prefix}/manifest.json",
        }
        if drift_override.get("drift_note"):
            config_payload["drift_note"] = drift_override["drift_note"]

        governance_payload = {
            "workload_key": wkey,
            "eu_ai_act_category": manifest.get("eu_ai_act_category", "limited_risk"),
            "data_classification": manifest.get("data_classification", "internal"),
            "impact_assessment_status": manifest.get("impact_assessment_status", "not_started"),
            "pii_exposure": bool(manifest.get("pii_exposure", False)),
            "guardrails_configured": manifest.get("guardrails_configured", []),
            "owner_email": manifest.get("owner_email", ""),
            "risk_tier": manifest.get("risk_tier", "medium"),
        }

        try:
            _put_and_tag_ssm_param(
                ssm, f"/truvanai/ai-workloads/{wkey}/config", config_payload, wkey
            )
            ssm_params_written += 1
            _put_and_tag_ssm_param(
                ssm, f"/truvanai/ai-workloads/{wkey}/governance", governance_payload, wkey
            )
            ssm_params_written += 1
        except ClientError as exc:
            warnings.append(f"SSM skipped for {wkey}: {exc.response.get('Error', {}).get('Code', exc)}")

        # CloudWatch Logs: structured JSON telemetry/guardrail events
        log_group = f"/truvanai/ai/{wkey}"
        log_stream = "runtime-events"
        try:
            try:
                logs.create_log_group(
                    logGroupName=log_group,
                    tags={"ManagedBy": "TruvanAI-Demo", "Workload": wkey},
                )
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "ResourceAlreadyExistsException":
                    raise
            try:
                logs.create_log_stream(logGroupName=log_group, logStreamName=log_stream)
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "ResourceAlreadyExistsException":
                    raise

            now_ms = int(time.time() * 1000)
            raw_logs = item.get("cloudwatch_logs", [])
            events = []
            for i, entry in enumerate(raw_logs):
                msg_str = json.dumps(entry) if isinstance(entry, dict) else str(entry)
                events.append(
                    {
                        "timestamp": now_ms - (len(raw_logs) - i) * 1000,
                        "message": msg_str,
                    }
                )
            if events:
                logs.put_log_events(
                    logGroupName=log_group,
                    logStreamName=log_stream,
                    logEvents=events,
                )
                cw_streams_written += 1
                cw_events_written += len(events)
        except ClientError as exc:
            warnings.append(
                f"CloudWatch skipped for {wkey}: {exc.response.get('Error', {}).get('Code', exc)}"
            )

    shadow_ai_seeded = _seed_shadow_ai_edge_cases(
        session=session,
        account_id=account_id,
        region=region,
        ssm=ssm,
        logs=logs,
        warnings=warnings,
    )
    hard_mode_seeded = _seed_hard_mode(
        session=session,
        account_id=account_id,
        region=region,
        ssm=ssm,
        logs=logs,
        warnings=warnings,
    )
    ground_truth_path = _write_ground_truth(
        account_id=account_id,
        region=region,
        workloads=workloads,
    )

    return {
        "aws_account_id": account_id,
        "aws_region": region,
        "s3_bucket": bucket,
        "workloads_seeded": len(workloads),
        "s3_objects_written": s3_objects_written,
        "ssm_params_written": ssm_params_written,
        "cloudwatch_streams_written": cw_streams_written,
        "cloudwatch_events_written": cw_events_written,
        "shadow_ai_seeded": shadow_ai_seeded,
        "hard_mode_seeded": hard_mode_seeded,
        "ground_truth_path": ground_truth_path,
        "warnings": sorted(set(warnings)),
    }
