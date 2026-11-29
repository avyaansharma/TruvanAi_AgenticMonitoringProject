"""Real-time AWS EventBridge / CloudTrail AI Governance Event Trigger & Poller."""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Tuple

import boto3
from botocore.exceptions import ClientError
from opentelemetry.trace import SpanKind, Status, StatusCode
from sqlalchemy.orm import Session, sessionmaker

from backend.agents.classifier import (
    build_iso42001_controls_matrix,
    classify_and_recommend,
    compute_evidence_hash,
    compute_iso42001_audit,
)
from backend.aws.session import build_boto_session
from backend.config import Settings, get_settings
from backend.db.models import AIRegistry, AWSGovernanceEvent
from backend.telemetry.otel_exporter import current_trace_id_hex

logger = logging.getLogger(__name__)

SUPPORTED_AI_EVENTS = {
    "CreateAgent",
    "UpdateAgent",
    "DeleteAgent",
    "CreateFunction20150331",
    "UpdateFunctionConfiguration20150331",
    "PutParameter",
    "CreateEndpoint",
    "CreateKnowledgeBase",
    "CreateGuardrail",
    "InvokeModel",
    "Converse",
    "CreateStateMachine",
    "RegisterTaskDefinition",
    "PutRolePolicy",
    "AttachRolePolicy",
}

EVENTBRIDGE_RULE_NAME = "truvanai-ai-governance-watch"
EVENTBRIDGE_CONNECTION_NAME = "truvanai-webhook-connection"
EVENTBRIDGE_API_DESTINATION_NAME = "truvanai-webhook-destination"

EVENTBRIDGE_EVENT_PATTERN: Dict[str, Any] = {
    "source": [
        "aws.bedrock",
        "aws.sagemaker",
        "aws.lambda",
        "aws.ssm",
        "aws.states",
        "aws.ecs",
        "aws.iam",
    ],
    "detail-type": ["AWS API Call via CloudTrail"],
    "detail": {
        "eventName": sorted(SUPPORTED_AI_EVENTS),
    },
}


def _slugify(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", (raw or "").strip().lower()).strip("-")
    return cleaned[:96] or f"aws-resource-{uuid.uuid4().hex[:8]}"


def _parse_event_time(val: Any) -> datetime:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    if isinstance(val, str) and val.strip():
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception as exc:
            logger.debug("Failed to parse EventBridge event time %r: %s", val, exc)
    return datetime.now(timezone.utc)


def _extract_resource_evidence(
    envelope: Dict[str, Any], region: str, account_id: str
) -> Tuple[str, str, Dict[str, Any] | None]:
    """Return (resource_key, action_mode, evidence_dict_or_none) from an AWS EventBridge CloudTrail envelope."""
    detail = envelope.get("detail") or {}
    event_name = str(detail.get("eventName") or "")
    req = detail.get("requestParameters") or {}
    resp = detail.get("responseElements") or {}

    if event_name == "DeleteAgent":
        agent_id = str(req.get("agentId") or req.get("agentName") or "").strip()
        wkey = f"live-bedrock-{_slugify(agent_id)}" if agent_id else f"live-bedrock-{uuid.uuid4().hex[:6]}"
        return wkey, "mark_missing", None

    if event_name in ("CreateAgent", "UpdateAgent"):
        agent_obj = resp.get("agent") if isinstance(resp.get("agent"), dict) else {}
        agent_name = str(req.get("agentName") or agent_obj.get("agentName") or "BedrockAgent")
        agent_id = str(agent_obj.get("agentId") or req.get("agentId") or _slugify(agent_name))
        wkey = f"live-bedrock-{_slugify(agent_id)}"
        model = str(req.get("foundationModel") or agent_obj.get("foundationModel") or "claude-3-5-sonnet")
        return (
            wkey,
            "upsert",
            {
                "workload_key": wkey,
                "discovery_source": "live_aws_api",
                "aws_account_id": account_id,
                "aws_region": region,
                "manifest": {
                    "workload_key": wkey,
                    "name": agent_name,
                    "description": str(req.get("description") or f"Real-time EventBridge {event_name} Bedrock Agent"),
                    "business_unit": "Cloud Platform",
                    "owner_email": "",
                    "aws_service": "bedrock-agent",
                    "aws_resource_arns": [f"arn:aws:bedrock:{region}:{account_id}:agent/{agent_id}"],
                    "current_model": model,
                    "model_provider": "anthropic" if "claude" in model.lower() else "amazon",
                    "runtime_framework": "aws-bedrock-agent",
                    "orchestration_pattern": "bedrock_agent_loop",
                    "tools_connected": ["action_group_tool"],
                    "iam_permission_scope": "read_write",
                    "impact_assessment_status": "not_started",
                    "monitoring_enabled": True,
                },
            },
        )

    if event_name == "CreateKnowledgeBase":
        kb_obj = resp.get("knowledgeBase") if isinstance(resp.get("knowledgeBase"), dict) else {}
        kb_name = str(req.get("name") or kb_obj.get("name") or "BedrockKnowledgeBase")
        kb_id = str(kb_obj.get("knowledgeBaseId") or _slugify(kb_name))
        wkey = f"live-bedrock-kb-{_slugify(kb_id)}"
        return (
            wkey,
            "upsert",
            {
                "workload_key": wkey,
                "discovery_source": "live_aws_api",
                "aws_account_id": account_id,
                "aws_region": region,
                "manifest": {
                    "workload_key": wkey,
                    "name": kb_name,
                    "description": str(req.get("description") or "Real-time EventBridge Bedrock Knowledge Base"),
                    "business_unit": "Knowledge & Search",
                    "owner_email": "",
                    "aws_service": "bedrock-knowledge-base",
                    "aws_resource_arns": [f"arn:aws:bedrock:{region}:{account_id}:knowledge-base/{kb_id}"],
                    "current_model": "amazon.nova-pro",
                    "model_provider": "amazon",
                    "runtime_framework": "bedrock-knowledge-base",
                    "orchestration_pattern": "static_rag",
                    "iam_permission_scope": "read_only",
                    "impact_assessment_status": "not_started",
                    "monitoring_enabled": True,
                },
            },
        )

    if event_name == "CreateEndpoint":
        ep_name = str(req.get("endpointName") or resp.get("endpointArn", "").split("/")[-1] or "sagemaker-ep")
        wkey = f"live-sagemaker-{_slugify(ep_name)}"
        return (
            wkey,
            "upsert",
            {
                "workload_key": wkey,
                "discovery_source": "live_aws_api",
                "aws_account_id": account_id,
                "aws_region": region,
                "manifest": {
                    "workload_key": wkey,
                    "name": ep_name,
                    "description": "Real-time EventBridge Amazon SageMaker Endpoint deployment",
                    "business_unit": "ML Platform",
                    "owner_email": "",
                    "aws_service": "sagemaker",
                    "aws_resource_arns": [
                        str(resp.get("endpointArn") or f"arn:aws:sagemaker:{region}:{account_id}:endpoint/{ep_name}")
                    ],
                    "current_model": "xgboost-v2.1",
                    "model_provider": "in_house_ml",
                    "runtime_framework": "sagemaker-endpoint",
                    "orchestration_pattern": "stateless_inference",
                    "iam_permission_scope": "read_only",
                    "impact_assessment_status": "not_started",
                    "monitoring_enabled": True,
                },
            },
        )

    if event_name in ("CreateFunction20150331", "UpdateFunctionConfiguration20150331"):
        fn_name = str(req.get("functionName") or resp.get("functionName") or "lambda-ai-fn")
        wkey = f"live-lambda-{_slugify(fn_name)}"
        is_agent_hint = any(k in fn_name.lower() for k in ("agent", "bot", "orchestrator", "mcp"))
        return (
            wkey,
            "upsert",
            {
                "workload_key": wkey,
                "discovery_source": "live_aws_api",
                "aws_account_id": account_id,
                "aws_region": region,
                "manifest": {
                    "workload_key": wkey,
                    "name": fn_name,
                    "description": str(req.get("description") or f"Real-time EventBridge Lambda deployment ({fn_name})"),
                    "business_unit": "Unassigned (Shadow AI)",
                    "owner_email": "",
                    "aws_service": "lambda",
                    "aws_resource_arns": [
                        str(resp.get("functionArn") or f"arn:aws:lambda:{region}:{account_id}:function:{fn_name}")
                    ],
                    "current_model": "gemini-3.5-flash-lite",
                    "model_provider": "google",
                    "runtime_framework": str(req.get("runtime") or "python3.11-lambda"),
                    "orchestration_pattern": "agent_loop" if is_agent_hint else "single_shot_llm",
                    "tools_connected": ["lambda_tool"] if is_agent_hint else [],
                    "iam_permission_scope": "read_write" if is_agent_hint else "read_only",
                    "impact_assessment_status": "not_started",
                    "monitoring_enabled": False,
                },
            },
        )

    if event_name in ("InvokeModel", "Converse"):
        model_id = str(req.get("modelId") or "anthropic.claude-3-5-sonnet")
        actor_arn = str((detail.get("userIdentity") or {}).get("arn") or "unknown-caller")
        actor_label = actor_arn.split("/")[-1] or actor_arn
        wkey = f"shadow-bedrock-caller-{_slugify(actor_label)}"
        return (
            wkey,
            "upsert",
            {
                "workload_key": wkey,
                "discovery_source": "cloudtrail_invoke",
                "aws_account_id": account_id,
                "aws_region": region,
                "manifest": {
                    "workload_key": wkey,
                    "name": f"ShadowCaller:{actor_label}",
                    "description": f"Real-time EventBridge {event_name} call to {model_id} by {actor_arn}",
                    "business_unit": "Unassigned (Shadow AI)",
                    "owner_email": "",
                    "aws_service": "bedrock-runtime",
                    "aws_resource_arns": [actor_arn],
                    "current_model": model_id,
                    "model_provider": "anthropic" if "claude" in model_id.lower() else "aws.bedrock",
                    "runtime_framework": "aws-sdk-direct",
                    "orchestration_pattern": "single_shot_llm",
                    "iam_permission_scope": "read_write",
                    "impact_assessment_status": "not_started",
                    "monitoring_enabled": False,
                },
            },
        )

    if event_name == "CreateStateMachine":
        sm_name = str(req.get("name") or "shadow-sfn-ai")
        wkey = f"live-sfn-{_slugify(sm_name)}"
        return (
            wkey,
            "upsert",
            {
                "workload_key": wkey,
                "discovery_source": "step_functions",
                "aws_account_id": account_id,
                "aws_region": region,
                "manifest": {
                    "workload_key": wkey,
                    "name": sm_name,
                    "description": f"Real-time EventBridge Step Functions state machine ({sm_name})",
                    "business_unit": "Unassigned (Shadow AI)",
                    "owner_email": "",
                    "aws_service": "stepfunctions",
                    "aws_resource_arns": [
                        str(resp.get("stateMachineArn") or f"arn:aws:states:{region}:{account_id}:stateMachine:{sm_name}")
                    ],
                    "runtime_framework": "aws-step-functions",
                    "orchestration_pattern": "step_functions_agent_workflow",
                    "iam_permission_scope": "read_write",
                    "impact_assessment_status": "not_started",
                    "monitoring_enabled": True,
                },
            },
        )

    if event_name == "RegisterTaskDefinition":
        family = str(req.get("family") or "shadow-ecs-task")
        wkey = f"live-ecs-{_slugify(family)}"
        return (
            wkey,
            "upsert",
            {
                "workload_key": wkey,
                "discovery_source": "ecs_task_def",
                "aws_account_id": account_id,
                "aws_region": region,
                "manifest": {
                    "workload_key": wkey,
                    "name": family,
                    "description": f"Real-time EventBridge ECS task definition ({family})",
                    "business_unit": "Unassigned (Shadow AI)",
                    "owner_email": "",
                    "aws_service": "ecs",
                    "aws_resource_arns": [
                        str((resp.get("taskDefinition") or {}).get("taskDefinitionArn") or f"arn:aws:ecs:{region}:{account_id}:task-definition/{family}")
                    ],
                    "runtime_framework": "aws-ecs-fargate",
                    "orchestration_pattern": "single_shot_llm",
                    "iam_permission_scope": "read_write",
                    "impact_assessment_status": "not_started",
                    "monitoring_enabled": False,
                },
            },
        )

    if event_name in ("PutRolePolicy", "AttachRolePolicy"):
        role_name = str(req.get("roleName") or "shadow-ai-role")
        pol_name = str(req.get("policyName") or req.get("policyArn") or "")
        if not any(k in pol_name.lower() for k in ("bedrock", "sagemaker", "ai", "llm", "agent")):
            return _slugify(role_name), "audit_only", None
        wkey = f"shadow-iam-{_slugify(role_name)}"
        return (
            wkey,
            "upsert",
            {
                "workload_key": wkey,
                "discovery_source": "iam_ai_principal",
                "aws_account_id": account_id,
                "aws_region": region,
                "manifest": {
                    "workload_key": wkey,
                    "name": role_name,
                    "description": f"Real-time EventBridge IAM AI policy grant ({pol_name}) on {role_name}",
                    "business_unit": "Unassigned (Shadow AI)",
                    "owner_email": "",
                    "aws_service": "iam",
                    "aws_resource_arns": [f"arn:aws:iam::{account_id}:role/{role_name}"],
                    "runtime_framework": "iam-principal",
                    "orchestration_pattern": "single_shot_llm",
                    "iam_permission_scope": "read_write",
                    "impact_assessment_status": "not_started",
                    "monitoring_enabled": False,
                },
            },
        )

    if event_name == "PutParameter":
        pname = str(req.get("name") or "")
        if not pname.startswith("/truvanai/ai-workloads/"):
            return _slugify(pname.strip("/").replace("/", "-") or "ssm-param"), "ignored", None
        wkey = ""
        segs = pname.split("/")
        if len(segs) >= 4:
            wkey = segs[3]
        if not wkey:
            wkey = _slugify(pname.strip("/").replace("/", "-"))
        raw_val = req.get("value")
        parsed_val: Dict[str, Any] = {}
        if isinstance(raw_val, str):
            try:
                parsed_val = json.loads(raw_val)
            except Exception:
                parsed_val = {}
        elif isinstance(raw_val, dict):
            parsed_val = raw_val
        return (
            wkey,
            "ssm_drift_reaudit",
            {
                "workload_key": wkey,
                "discovery_source": "ssm_orphan",
                "ssm_parameter_arn": f"arn:aws:ssm:{region}:{account_id}:parameter{pname}" if pname else "",
                "ssm_config": parsed_val,
                "manifest": {
                    "workload_key": wkey,
                    "name": str(parsed_val.get("name") or wkey),
                    "description": f"Real-time EventBridge SSM PutParameter update on {pname}",
                    "business_unit": "Unassigned (Shadow AI)",
                    "owner_email": "",
                    "aws_service": str(parsed_val.get("aws_service") or "ssm"),
                    "current_model": str(parsed_val.get("current_model") or "gemini-3.5-flash-lite"),
                    "iam_permission_scope": str(parsed_val.get("iam_permission_scope") or "read_write"),
                    "impact_assessment_status": "not_started",
                    "monitoring_enabled": bool(parsed_val.get("monitoring_enabled", False)),
                },
            },
        )

    if event_name == "CreateGuardrail":
        gr_name = str(req.get("name") or resp.get("guardrailId") or "bedrock-guardrail")
        return _slugify(gr_name), "audit_only", None

    return _slugify(event_name or "unknown"), "ignored", None


def process_eventbridge_event(
    envelope: Dict[str, Any],
    session_factory: sessionmaker[Session] | Callable[[], Session],
    settings: Settings | None = None,
    tracer: Any = None,
) -> Dict[str, Any]:
    """Process an AWS EventBridge CloudTrail envelope, emit OTel span, update `ai_registry`, and log `aws_governance_events`."""
    cfg = settings or get_settings()
    if tracer is None:
        from opentelemetry import trace as otel_trace

        tracer = otel_trace.get_tracer("truvanai.eventbridge", "0.3.0")

    detail = envelope.get("detail") or {}
    event_id = str(envelope.get("id") or detail.get("eventID") or uuid.uuid4()).strip()[:64]
    if not event_id:
        event_id = str(uuid.uuid4())[:64]
    event_source = str(detail.get("eventSource") or envelope.get("source") or "aws.cloudtrail")
    event_name = str(detail.get("eventName") or "UnknownEvent")
    region = str(envelope.get("region") or detail.get("awsRegion") or cfg.effective_aws_region)
    account_id = str(envelope.get("account") or detail.get("recipientAccountId") or "")
    actor_arn = str((detail.get("userIdentity") or {}).get("arn") or "arn:aws:iam::unknown:unknown")
    event_time = _parse_event_time(envelope.get("time") or detail.get("eventTime"))

    now_dt = datetime.now(timezone.utc)
    trace_id_hex = ""

    with session_factory() as dedup_db:
        dialect_name = dedup_db.bind.dialect.name if dedup_db.bind is not None else "sqlite"
        if dialect_name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as dialect_insert
        else:
            from sqlalchemy.dialects.sqlite import insert as dialect_insert

        claim_stmt = (
            dialect_insert(AWSGovernanceEvent)
            .values(
                event_id=event_id,
                event_time=event_time,
                event_source=event_source,
                event_name=event_name,
                aws_region=region,
                aws_account_id=account_id,
                actor_arn=actor_arn,
                resource_key="",
                system_id=None,
                action_taken="pending",
                status="processing",
                trace_id="",
                raw_detail_json={
                    "eventName": event_name,
                    "eventSource": event_source,
                },
            )
            .on_conflict_do_nothing(index_elements=["event_id"])
            .returning(AWSGovernanceEvent.event_id)
        )
        claimed_id = dedup_db.execute(claim_stmt).scalar_one_or_none()
        dedup_db.commit()
        if claimed_id is None:
            existing_ev = (
                dedup_db.query(AWSGovernanceEvent)
                .filter(AWSGovernanceEvent.event_id == event_id)
                .first()
            )
            return {
                "status": "duplicate_ignored",
                "event_id": event_id,
                "action_taken": existing_ev.action_taken if existing_ev else "pending",
                "resource_key": existing_ev.resource_key if existing_ev else "",
                "trace_id": existing_ev.trace_id if existing_ev else "",
            }

    with tracer.start_as_current_span(
        "invoke_agent TruvanAI-EventBridge-Trigger",
        kind=SpanKind.SERVER,
        attributes={
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "TruvanAI-EventBridge-Trigger",
            "gen_ai.agent.version": "0.3.0",
            "gen_ai.provider.name": "aws.eventbridge",
            "truvanai.workload_key": "truvanai-eventbridge-agent",
            "aws.eventbridge.event_name": event_name,
            "aws.eventbridge.event_source": event_source,
            "aws.region": region,
        },
    ) as root_span:
        trace_id_hex = current_trace_id_hex()
        wkey, mode, synthesized_ev = _extract_resource_evidence(envelope, region, account_id)

        db = session_factory()
        action_taken = "ignored_unsupported"
        status_str = "ignored"
        affected_system_id: str | None = None
        affected_item: Dict[str, Any] | None = None

        try:
            existing = db.query(AIRegistry).filter(AIRegistry.workload_key == wkey).first()

            if mode == "mark_missing":
                if existing:
                    existing.lifecycle_status = "missing_in_aws"
                    existing.missing_since = existing.missing_since or now_dt
                    affected_system_id = existing.system_id
                    action_taken = "marked_missing"
                    status_str = "processed"
                else:
                    action_taken = "delete_target_not_found"
                    status_str = "processed"

            elif mode == "audit_only":
                action_taken = "recorded_guardrail_event"
                status_str = "processed"

            elif mode == "ssm_drift_reaudit" and existing is not None and synthesized_ev:
                ssm_cfg = synthesized_ev.get("ssm_config") or {}
                new_model = str(ssm_cfg.get("current_model") or "").strip()
                if new_model and existing.current_model and new_model.lower() != existing.current_model.lower():
                    drift_msg = (
                        f"Real-time EventBridge PutParameter changed SSM current_model='{new_model}' "
                        f"vs registered manifest '{existing.current_model}'."
                    )
                    existing.config_drift_detected = True
                    existing.drift_details = drift_msg

                    effective_manifest = {
                        "owner_email": existing.owner_email or "",
                        "risk_tier": existing.risk_tier or "medium",
                        "impact_assessment_status": existing.impact_assessment_status or "not_started",
                        "pii_exposure": bool(existing.pii_exposure),
                        "human_oversight_mechanism": existing.human_oversight_mechanism or "",
                        "guardrails_configured": list(existing.guardrails_configured or []),
                        "monitoring_enabled": bool(existing.monitoring_enabled),
                        "data_sources": list(existing.data_sources or []),
                        "iam_permission_scope": existing.iam_permission_scope or "read_only",
                        "intended_use": existing.intended_use or "",
                        "vendor_name": existing.vendor_name or "",
                        "data_classification": existing.data_classification or "internal",
                    }
                    indicators = dict(existing.agent_indicators or {})
                    score, deterministic_gaps = compute_iso42001_audit(
                        effective_manifest,
                        indicators,
                        config_drift_detected=True,
                        drift_details=drift_msg,
                    )
                    controls_matrix = build_iso42001_controls_matrix(
                        effective_manifest,
                        indicators,
                        config_drift_detected=True,
                        drift_details=drift_msg,
                    )
                    merged_gaps: List[Dict[str, Any]] = list(deterministic_gaps)
                    seen_gaps = {
                        (str(g.get("clause", "")), str(g.get("gap", "")))
                        for g in merged_gaps
                    }
                    for old_g in existing.compliance_gaps or []:
                        if not isinstance(old_g, dict):
                            continue
                        old_gap_text = str(old_g.get("gap", ""))
                        if "configuration drift detected" in old_gap_text.lower():
                            continue
                        key = (str(old_g.get("clause", "")), old_gap_text)
                        if key not in seen_gaps:
                            merged_gaps.append(old_g)
                            seen_gaps.add(key)

                    existing.compliance_score = score
                    existing.compliance_gaps = merged_gaps
                    existing.iso42001_controls_matrix = controls_matrix
                    action_taken = "re_audited_drift"
                else:
                    action_taken = "refreshed_ssm_metadata"
                if synthesized_ev.get("ssm_parameter_arn"):
                    existing.ssm_parameter_arn = synthesized_ev["ssm_parameter_arn"]
                existing.last_discovered_at = now_dt
                affected_system_id = existing.system_id
                status_str = "processed"

            elif mode in ("upsert", "ssm_drift_reaudit") and synthesized_ev is not None:
                raw_classified = classify_and_recommend(synthesized_ev, cfg)
                classified = dict(raw_classified) if isinstance(raw_classified, dict) else dict(vars(raw_classified))
                classified.pop("llm_telemetry", None)
                manifest = synthesized_ev["manifest"]
                indicators = classified["agent_indicators"]
                ev_hash = compute_evidence_hash(synthesized_ev, indicators, cfg)
                sys_id = existing.system_id if existing else str(uuid.uuid4())
                next_rev = now_dt.date() + timedelta(
                    days=90 if classified["risk_tier"] in ("high", "prohibited") else 180
                )
                record_data = dict(
                    system_id=sys_id,
                    workload_key=wkey,
                    name=manifest.get("name", wkey),
                    description=manifest.get("description", ""),
                    business_unit=manifest.get("business_unit", "Cloud Platform"),
                    owner_email=manifest.get("owner_email", ""),
                    lifecycle_status="prod",
                    environment="production",
                    is_agent=bool(classified["is_agent"]),
                    ai_type=classified["ai_type"],
                    autonomy_level=classified["autonomy_level"],
                    agent_indicators=indicators,
                    classification_confidence=float(classified["classification_confidence"]),
                    classification_rationale=classified["classification_rationale"],
                    classification_source=classified["classification_source"],
                    org_ai_role="deployer",
                    intended_use=manifest.get("intended_use", ""),
                    risk_tier=classified["risk_tier"],
                    eu_ai_act_category=classified["eu_ai_act_category"],
                    data_classification=classified["data_classification"],
                    guardrails_configured=classified["guardrails_configured"],
                    impact_assessment_status=manifest.get("impact_assessment_status", "not_started"),
                    pii_exposure=bool(manifest.get("pii_exposure", False)),
                    human_oversight_mechanism=manifest.get("human_oversight_mechanism", ""),
                    compliance_score=int(classified["compliance_score"]),
                    compliance_gaps=classified["compliance_gaps"],
                    iso42001_controls_matrix=classified["iso42001_controls_matrix"],
                    aws_account_id=account_id,
                    aws_region=region,
                    aws_service=manifest.get("aws_service", "bedrock-agent"),
                    aws_resource_arns=manifest.get("aws_resource_arns", []),
                    s3_artifact_uris=list(existing.s3_artifact_uris or []) if existing else [],
                    ssm_parameter_arn=str(
                        synthesized_ev.get("ssm_parameter_arn")
                        or (existing.ssm_parameter_arn if existing else "")
                        or ""
                    ),
                    cloudwatch_log_group=(existing.cloudwatch_log_group or "") if existing else "",
                    last_cloudwatch_event_at=existing.last_cloudwatch_event_at if existing else None,
                    config_drift_detected=bool(existing.config_drift_detected) if existing else False,
                    drift_details=(existing.drift_details or "") if existing else "",
                    current_model=manifest.get("current_model", ""),
                    model_provider=manifest.get("model_provider", ""),
                    data_sources=manifest.get("data_sources", []),
                    tools_connected=manifest.get("tools_connected", []),
                    iam_permission_scope=manifest.get("iam_permission_scope", "read_write"),
                    vendor_name=manifest.get("vendor_name", ""),
                    model_version="1.0.0",
                    deployment_date=now_dt.date(),
                    monitoring_enabled=bool(manifest.get("monitoring_enabled", False)),
                    last_discovered_at=now_dt,
                    last_classified_at=now_dt,
                    missing_since=None,
                    evidence_hash=ev_hash,
                    discovery_source=str(synthesized_ev.get("discovery_source", "live_aws_api")),
                    next_review_due=next_rev,
                    recommended_model=classified["recommended_model"],
                    recommendation_rationale=classified["recommendation_rationale"],
                    estimated_cost_savings_pct=float(classified["estimated_cost_savings_pct"]),
                    task_complexity_tier=classified["task_complexity_tier"],
                )
                if existing is not None and existing.discovery_source == "s3_manifest":
                    record_data["owner_email"] = existing.owner_email or record_data["owner_email"]
                    record_data["business_unit"] = existing.business_unit or record_data["business_unit"]
                    record_data["impact_assessment_status"] = (
                        existing.impact_assessment_status or record_data["impact_assessment_status"]
                    )
                    record_data["human_oversight_mechanism"] = (
                        existing.human_oversight_mechanism or record_data["human_oversight_mechanism"]
                    )
                    record_data["discovery_source"] = existing.discovery_source

                dialect_name = db.bind.dialect.name if db.bind is not None else "sqlite"
                if dialect_name == "postgresql":
                    from sqlalchemy.dialects.postgresql import insert as dialect_insert
                else:
                    from sqlalchemy.dialects.sqlite import insert as dialect_insert

                _attestation_preserve_cols = frozenset(
                    {
                        "system_id",
                        "workload_key",
                        "risk_tier_confirmed",
                        "eu_ai_act_confirmed",
                        "confirmed_by",
                        "confirmed_at",
                        "attestation_notes",
                    }
                )
                update_cols = {
                    k: v for k, v in record_data.items() if k not in _attestation_preserve_cols
                }
                stmt = dialect_insert(AIRegistry).values(**record_data).on_conflict_do_update(
                    index_elements=["workload_key"],
                    set_=update_cols,
                )
                db.execute(stmt)
                affected_system_id = sys_id
                action_taken = "upserted_registry"
                status_str = "processed"
                affected_item = {
                    "system_id": sys_id,
                    "workload_key": wkey,
                    "name": record_data["name"],
                    "is_agent": record_data["is_agent"],
                    "risk_tier": record_data["risk_tier"],
                    "compliance_score": record_data["compliance_score"],
                    "discovery_source": record_data["discovery_source"],
                }

            db.query(AWSGovernanceEvent).filter(
                AWSGovernanceEvent.event_id == event_id
            ).update(
                {
                    AWSGovernanceEvent.resource_key: wkey,
                    AWSGovernanceEvent.system_id: affected_system_id,
                    AWSGovernanceEvent.action_taken: action_taken,
                    AWSGovernanceEvent.status: status_str,
                    AWSGovernanceEvent.trace_id: trace_id_hex,
                    AWSGovernanceEvent.raw_detail_json: {
                        "eventName": event_name,
                        "eventSource": event_source,
                        "resource_key": wkey,
                    },
                }
            )
            db.commit()

            root_span.set_attribute("truvanai.resource_key", wkey)
            root_span.set_attribute("truvanai.action_taken", action_taken)
            if affected_system_id:
                root_span.set_attribute("truvanai.system_id", affected_system_id)
            else:
                crawler_row = (
                    db.query(AIRegistry.system_id)
                    .filter(AIRegistry.workload_key == "truvanai-crawler-agent")
                    .first()
                )
                if crawler_row:
                    root_span.set_attribute("truvanai.system_id", crawler_row.system_id)

            return {
                "status": status_str,
                "event": {
                    "event_id": event_id,
                    "event_time": event_time.isoformat(),
                    "event_source": event_source,
                    "event_name": event_name,
                    "aws_region": region,
                    "actor_arn": actor_arn,
                    "resource_key": wkey,
                    "action_taken": action_taken,
                    "status": status_str,
                    "trace_id": trace_id_hex,
                },
                "affected_system": affected_item,
            }
        except Exception as exc:
            db.rollback()
            try:
                db.query(AWSGovernanceEvent).filter(
                    AWSGovernanceEvent.event_id == event_id
                ).update(
                    {
                        AWSGovernanceEvent.status: "error",
                        AWSGovernanceEvent.action_taken: "error",
                    }
                )
                db.commit()
            except Exception:
                db.rollback()
            root_span.set_status(Status(StatusCode.ERROR, str(exc)))
            raise
        finally:
            db.close()


def poll_cloudtrail_ai_events(
    session_factory: sessionmaker[Session] | Callable[[], Session],
    settings: Settings | None = None,
    tracer: Any = None,
    boto_session: boto3.Session | None = None,
    max_results: int = 20,
) -> Dict[str, Any]:
    """Optional CloudTrail LookupEvents poller (degrades gracefully if IAM lacks cloudtrail:LookupEvents)."""
    cfg = settings or get_settings()
    region = cfg.effective_aws_region
    sess = boto_session or build_boto_session(cfg)
    ct = sess.client("cloudtrail", region_name=region)
    processed = 0
    warnings: List[str] = []

    try:
        resp = ct.lookup_events(MaxResults=max_results)
        for ev in resp.get("Events", []) or []:
            if ev.get("EventName") not in SUPPORTED_AI_EVENTS:
                continue
            raw = ev.get("CloudTrailEvent")
            detail = json.loads(raw) if isinstance(raw, str) else {}
            envelope = {
                "id": ev.get("EventId"),
                "source": ev.get("EventSource"),
                "detail-type": "AWS API Call via CloudTrail",
                "region": region,
                "time": ev.get("EventTime"),
                "detail": detail,
            }
            process_eventbridge_event(envelope, session_factory, settings=cfg, tracer=tracer)
            processed += 1
    except ClientError as exc:
        warnings.append(
            f"CloudTrail LookupEvents skipped: {exc.response.get('Error', {}).get('Code', exc)}"
        )

    return {"events_processed": processed, "warnings": warnings}


def ensure_eventbridge_rule(
    settings: Settings | None = None,
    boto_session: boto3.Session | None = None,
    target_arn: str | None = None,
    role_arn: str | None = None,
    webhook_url: str | None = None,
    dlq_arn: str | None = None,
) -> Dict[str, Any]:
    """Idempotently create/update EventBridge rule `truvanai-ai-governance-watch`, API Destination, and target."""
    cfg = settings or get_settings()
    region = cfg.effective_aws_region
    sess = boto_session or build_boto_session(cfg)
    events = sess.client("events", region_name=region)
    eff_target_arn = (target_arn if target_arn is not None else cfg.truvanai_eventbridge_target_arn).strip()
    eff_role_arn = (role_arn if role_arn is not None else cfg.truvanai_eventbridge_role_arn).strip()
    eff_webhook_url = (webhook_url if webhook_url is not None else cfg.truvanai_eventbridge_webhook_url).strip()
    eff_dlq_arn = (dlq_arn if dlq_arn is not None else cfg.truvanai_eventbridge_dlq_arn).strip()
    warnings: List[str] = []
    target_configured = False
    connection_arn = ""
    api_destination_arn = ""

    try:
        resp = events.put_rule(
            Name=EVENTBRIDGE_RULE_NAME,
            EventPattern=json.dumps(EVENTBRIDGE_EVENT_PATTERN),
            State="ENABLED",
            Description="TruvanAI real-time AI governance watcher for Bedrock, SageMaker, Lambda, and SSM CloudTrail API calls.",
            Tags=[{"Key": "ManagedBy", "Value": "TruvanAI-Demo"}],
        )

        if eff_webhook_url and not eff_target_arn:
            api_key_value = cfg.effective_eventbridge_secret
            if not api_key_value:
                warnings.append(
                    "TRUVANAI_EVENTBRIDGE_SECRET is empty; skipped EventBridge Connection/API Destination provisioning."
                )
            else:
                auth_params = {
                    "ApiKeyAuthParameters": {
                        "ApiKeyName": "X-TruvanAI-EventBridge-Secret",
                        "ApiKeyValue": api_key_value,
                    }
                }
                conn_desc = "TruvanAI API key connection for real-time EventBridge governance webhooks."
                try:
                    try:
                        conn_resp = events.create_connection(
                            Name=EVENTBRIDGE_CONNECTION_NAME,
                            Description=conn_desc,
                            AuthorizationType="API_KEY",
                            AuthParameters=auth_params,
                        )
                    except ClientError as conn_exc:
                        if conn_exc.response.get("Error", {}).get("Code") == "ResourceAlreadyExistsException":
                            conn_resp = events.update_connection(
                                Name=EVENTBRIDGE_CONNECTION_NAME,
                                Description=conn_desc,
                                AuthorizationType="API_KEY",
                                AuthParameters=auth_params,
                            )
                        else:
                            raise
                    connection_arn = str(conn_resp.get("ConnectionArn", ""))

                    dest_desc = "TruvanAI webhook API destination for real-time AI governance CloudTrail events."
                    try:
                        dest_resp = events.create_api_destination(
                            Name=EVENTBRIDGE_API_DESTINATION_NAME,
                            Description=dest_desc,
                            ConnectionArn=connection_arn,
                            InvocationEndpoint=eff_webhook_url,
                            HttpMethod="POST",
                            InvocationRateLimitPerSecond=10,
                        )
                    except ClientError as dest_exc:
                        if dest_exc.response.get("Error", {}).get("Code") == "ResourceAlreadyExistsException":
                            dest_resp = events.update_api_destination(
                                Name=EVENTBRIDGE_API_DESTINATION_NAME,
                                Description=dest_desc,
                                ConnectionArn=connection_arn,
                                InvocationEndpoint=eff_webhook_url,
                                HttpMethod="POST",
                                InvocationRateLimitPerSecond=10,
                            )
                        else:
                            raise
                    api_destination_arn = str(dest_resp.get("ApiDestinationArn", ""))
                    if api_destination_arn:
                        eff_target_arn = api_destination_arn
                except ClientError as dest_err:
                    dcode = dest_err.response.get("Error", {}).get("Code", str(dest_err))
                    warnings.append(f"EventBridge API Destination setup skipped: {dcode}")

        if eff_target_arn:
            target_spec: Dict[str, Any] = {
                "Id": "truvanai-governance-target",
                "Arn": eff_target_arn,
                "RetryPolicy": {
                    "MaximumRetryAttempts": 3,
                    "MaximumEventAgeInSeconds": 3600,
                },
            }
            if eff_role_arn:
                target_spec["RoleArn"] = eff_role_arn
            if eff_dlq_arn:
                target_spec["DeadLetterConfig"] = {"Arn": eff_dlq_arn}
            try:
                put_resp = events.put_targets(
                    Rule=EVENTBRIDGE_RULE_NAME,
                    Targets=[target_spec],
                )
                failed_count = int((put_resp or {}).get("FailedEntryCount", 0) or 0)
                if failed_count > 0:
                    failed_entries = (put_resp or {}).get("FailedEntries", [])
                    warnings.append(
                        f"EventBridge PutTargets reported FailedEntryCount={failed_count}: {failed_entries}"
                    )
                    target_configured = False
                else:
                    target_configured = True
            except ClientError as target_exc:
                tcode = target_exc.response.get("Error", {}).get("Code", str(target_exc))
                warnings.append(f"EventBridge PutTargets skipped: {tcode}")

        return {
            "status": "enabled",
            "rule_name": EVENTBRIDGE_RULE_NAME,
            "rule_arn": resp.get("RuleArn", ""),
            "region": region,
            "target_configured": target_configured,
            "target_arn": eff_target_arn if target_configured else "",
            "connection_arn": connection_arn,
            "api_destination_arn": api_destination_arn,
            "dlq_arn": eff_dlq_arn,
            "watched_events": sorted(SUPPORTED_AI_EVENTS),
            "warnings": warnings,
        }
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", str(exc))
        return {
            "status": "skipped",
            "rule_name": EVENTBRIDGE_RULE_NAME,
            "rule_arn": "",
            "region": region,
            "target_configured": False,
            "target_arn": "",
            "connection_arn": "",
            "api_destination_arn": "",
            "dlq_arn": eff_dlq_arn,
            "watched_events": sorted(SUPPORTED_AI_EVENTS),
            "warnings": [f"EventBridge PutRule skipped: {code}"],
        }
