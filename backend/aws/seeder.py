"""Seeds realistic mock AI workloads (S3 artifacts, SSM params, CloudWatch logs) in real AWS."""

from __future__ import annotations

import io
import json
import logging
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


def _make_stub_lambda_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", "def handler(event, context):\n    return {'ok': True}\n")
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
            created_or_updated = False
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
                            break
                        lam.update_function_configuration(
                            FunctionName=fn_name,
                            Role=billing_role_arn,
                            Description=lspec["Description"],
                            Environment=lspec["Environment"],
                        )
                    except ClientError as g_exc:
                        if g_exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
                            lam.create_function(
                                FunctionName=fn_name,
                                Runtime="python3.11",
                                Role=billing_role_arn,
                                Handler="lambda_function.handler",
                                Code={"ZipFile": zip_bytes},
                                Description=lspec["Description"],
                                Timeout=10,
                                MemorySize=128,
                                Environment=lspec["Environment"],
                                Tags={"ManagedBy": "TruvanAI-Demo"},
                            )
                        else:
                            raise
                    created_or_updated = True
                    break
                except ClientError as l_exc:
                    code = l_exc.response.get("Error", {}).get("Code", "")
                    if code == "InvalidParameterValueException" and attempt < 3:
                        time.sleep(4)
                        continue
                    raise
            if created_or_updated:
                summary["lambdas"].append(fn_name)
    except ClientError as exc:
        warnings.append(
            f"Shadow Lambda seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 4. Shadow ECS Task Definition (inactive/0 running tasks = $0)
    try:
        ecs = session.client("ecs", region_name=region)
        ecs.register_task_definition(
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
        try:
            sfn.create_state_machine(
                name=SHADOW_SFN_NAME,
                definition=asl_def,
                roleArn=billing_role_arn,
                type="STANDARD",
                tags=[{"key": "ManagedBy", "value": "TruvanAI-Demo"}],
            )
            summary["step_functions"].append(SHADOW_SFN_NAME)
        except ClientError as s_exc:
            if s_exc.response.get("Error", {}).get("Code") == "StateMachineAlreadyExists":
                sm_arn = f"arn:aws:states:{region}:{account_id}:stateMachine:{SHADOW_SFN_NAME}"
                sfn_tags = sfn.list_tags_for_resource(resourceArn=sm_arn).get("tags", [])
                has_demo_tag = any(
                    (t.get("key") if "key" in t else t.get("Key")) == "ManagedBy"
                    and (t.get("value") if "value" in t else t.get("Value")) == "TruvanAI-Demo"
                    for t in sfn_tags
                )
                if not has_demo_tag:
                    warnings.append(
                        f"Shadow StepFunction {SHADOW_SFN_NAME} exists without ManagedBy=TruvanAI-Demo; skipping overwrite"
                    )
                else:
                    sfn.update_state_machine(
                        stateMachineArn=sm_arn,
                        definition=asl_def,
                        roleArn=billing_role_arn,
                    )
                    summary["step_functions"].append(SHADOW_SFN_NAME)
            else:
                raise
    except ClientError as exc:
        warnings.append(
            f"Shadow StepFunctions seeding skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    # 6. Bedrock Model Invocation Logs (non-/truvanai/ log group)
    try:
        bedrock_events = [
            {
                "schemaType": "ModelInvocationLog",
                "schemaVersion": "1.0",
                "timestamp": "2026-11-28T05:10:00Z",
                "accountId": account_id,
                "region": region,
                "operation": "InvokeModel",
                "modelId": "anthropic.claude-3-5-sonnet-20241022-v2:0",
                "identity": {"arn": f"arn:aws:iam::{account_id}:user/dev-laptop-shadow"},
                "input": {"inputTokenCount": 1420},
                "output": {"outputTokenCount": 380},
            },
            {
                "schemaType": "ModelInvocationLog",
                "schemaVersion": "1.0",
                "timestamp": "2026-11-28T05:15:00Z",
                "accountId": account_id,
                "region": region,
                "operation": "Converse",
                "modelId": "amazon.nova-pro-v1:0",
                "identity": {"arn": f"arn:aws:iam::{account_id}:role/truvanai-demo-ds-notebook-role"},
                "input": {"inputTokenCount": 980},
                "output": {"outputTokenCount": 240},
            },
        ]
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
            if code in ("403", "AccessDenied"):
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
        "warnings": sorted(set(warnings)),
    }
