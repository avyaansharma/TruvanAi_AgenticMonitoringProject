"""Phase 4 unit tests: entity correlation & behavior-first classification."""

from __future__ import annotations

import json
from typing import Any, Dict

from backend.agents.classifier import (
    _build_audit_rubric_header,
    _compact_evidence_block,
    build_iso42001_controls_matrix,
    classify_and_recommend,
    classify_heuristic_fallback,
    compute_iso42001_audit,
    extract_structural_indicators,
)
from backend.agents.crawler_helpers import _correlate_live_entities


def _make_lambda_entry(fn_name: str, role_arn: str) -> Dict[str, Any]:
    wkey = f"live-lambda-{fn_name.lower()}"
    return {
        "workload_key": wkey,
        "discovery_source": "live_aws_api",
        "s3_uris": [],
        "otel_traces": [],
        "aws_account_id": "123456789012",
        "aws_region": "ap-southeast-2",
        "shadow_signals": ["iam_role:bedrock:InvokeModel"],
        "manifest": {
            "workload_key": wkey,
            "name": fn_name,
            "description": f"Lambda {fn_name}",
            "business_unit": "Unassigned (Shadow AI)",
            "owner_email": "",
            "aws_service": "lambda",
            "aws_resource_arns": [
                f"arn:aws:lambda:ap-southeast-2:123456789012:function:{fn_name}",
                role_arn,
            ],
            "runtime_framework": "python3.11",
            "orchestration_pattern": "single_shot_llm",
            "iam_permission_scope": "read_write",
            "impact_assessment_status": "not_started",
            "monitoring_enabled": False,
        },
    }


def test_correlate_live_entities_stitches_by_fn_name_without_merging_shared_role():
    shared_role = "arn:aws:iam::123456789012:role/ops-workflow-worker-role"
    order_arn = "arn:aws:sts::123456789012:assumed-role/ops-workflow-worker-role/order-sync-worker"
    refund_arn = "arn:aws:sts::123456789012:assumed-role/ops-workflow-worker-role/refund-triage-agent"

    live_entries: Dict[str, Dict[str, Any]] = {
        "live-lambda-order-sync-worker": _make_lambda_entry("order-sync-worker", shared_role),
        "live-lambda-refund-triage-agent": _make_lambda_entry("refund-triage-agent", shared_role),
        "shadow-bedrock-caller-order-sync-worker": {
            "workload_key": "shadow-bedrock-caller-order-sync-worker",
            "discovery_source": "bedrock_invocation_log",
            "shadow_signals": ["bedrock_log:InvokeModel:anthropic.claude-3-5-sonnet"],
            "manifest": {
                "workload_key": "shadow-bedrock-caller-order-sync-worker",
                "name": "BedrockCaller:order-sync-worker",
                "aws_resource_arns": [order_arn],
                "current_model": "anthropic.claude-3-5-sonnet",
                "model_provider": "anthropic",
            },
        },
        "shadow-ct-assumed-role-ops-workflow-worker-role-order-sync-worker": {
            "workload_key": "shadow-ct-assumed-role-ops-workflow-worker-role-order-sync-worker",
            "discovery_source": "cloudtrail_invoke",
            "shadow_signals": ["cloudtrail:InvokeModel"],
            "manifest": {
                "workload_key": "shadow-ct-assumed-role-ops-workflow-worker-role-order-sync-worker",
                "name": "CloudTrailCaller:assumed-role/ops-workflow-worker-role/order-sync-worker",
                "aws_resource_arns": [],
            },
        },
        "live-apigw-order-sync-api": {
            "workload_key": "live-apigw-order-sync-api",
            "discovery_source": "api_gateway",
            "integration_uris": [
                "arn:aws:lambda:ap-southeast-2:123456789012:function:order-sync-worker"
            ],
            "shadow_signals": [
                "apigw_integration:arn:aws:lambda:ap-southeast-2:123456789012:function:order-sync-worker"
            ],
            "manifest": {
                "workload_key": "live-apigw-order-sync-api",
                "name": "order-sync-api",
                "description": "API Gateway HTTP API fronting order-sync-worker",
                "aws_resource_arns": ["arn:aws:apigateway:ap-southeast-2::/apis/apigw001"],
            },
        },
    }

    behavioral_result = {
        "profiles_by_identity": {
            order_arn: {
                "identity": order_arn,
                "workload_name": "order-sync-worker",
                "inferred_behavior_class": "single_shot_llm",
                "behavior_confidence": 0.85,
                "has_runtime_guardrail": False,
                "observed_aws_actions": ["InvokeModel"],
                "observed_write_actions": [],
                "interleaved_tool_loops": 0,
                "touched_pii_resources": [],
                "iam_least_privilege_gap": True,
                "read_then_llm_only": 1,
                "evidence_sources": ["bedrock_invocation_log", "cloudtrail"],
            },
            refund_arn: {
                "identity": refund_arn,
                "workload_name": "refund-triage-agent",
                "inferred_behavior_class": "autonomous_agent",
                "behavior_confidence": 0.94,
                "has_runtime_guardrail": True,
                "observed_aws_actions": ["GetItem", "InvokeModel", "PutItem"],
                "observed_write_actions": ["PutItem"],
                "interleaved_tool_loops": 2,
                "touched_pii_resources": ["truvanai-orders-live"],
                "iam_least_privilege_gap": False,
                "read_then_llm_only": 0,
                "evidence_sources": ["bedrock_invocation_log", "cloudtrail"],
            },
        },
        "profiles_by_workload": {},
    }

    correlated = _correlate_live_entities(live_entries, behavioral_result=behavioral_result)

    # Both canonical Lambdas remain distinct despite sharing ops-workflow-worker-role
    assert "live-lambda-order-sync-worker" in correlated
    assert "live-lambda-refund-triage-agent" in correlated
    # Duplicate Bedrock caller, CloudTrail caller, and API Gateway rows were stitched & removed
    assert "shadow-bedrock-caller-order-sync-worker" not in correlated
    assert "shadow-ct-assumed-role-ops-workflow-worker-role-order-sync-worker" not in correlated
    assert "live-apigw-order-sync-api" not in correlated

    order_entry = correlated["live-lambda-order-sync-worker"]
    refund_entry = correlated["live-lambda-refund-triage-agent"]

    assert order_entry["manifest"]["current_model"] == "anthropic.claude-3-5-sonnet"
    assert "arn:aws:apigateway:ap-southeast-2::/apis/apigw001" in order_entry["manifest"]["aws_resource_arns"]
    assert len(order_entry["api_gateway_endpoints"]) == 1
    assert order_entry["api_gateway_endpoints"][0]["api_name"] == "order-sync-api"
    assert "cloudtrail:InvokeModel" in order_entry["shadow_signals"]

    # Distinct behavioral profiles attached cleanly (JSON-serializable)
    assert order_entry["behavioral_profile"]["inferred_behavior_class"] == "single_shot_llm"
    assert refund_entry["behavioral_profile"]["inferred_behavior_class"] == "autonomous_agent"
    assert json.loads(json.dumps(order_entry["behavioral_profile"])) == order_entry["behavioral_profile"]


def test_extract_structural_indicators_surfaces_behavioral_profile():
    ev = {
        "manifest": {"name": "order-sync-worker", "iam_permission_scope": "read_only"},
        "behavioral_profile": {
            "inferred_behavior_class": "autonomous_agent",
            "behavior_confidence": 0.92,
            "has_runtime_guardrail": False,
            "observed_aws_actions": ["GetItem", "PutItem"],
            "observed_write_actions": ["PutItem"],
            "interleaved_tool_loops": 2,
            "touched_pii_resources": ["truvanai-orders-live"],
            "iam_least_privilege_gap": True,
            "read_then_llm_only": 0,
            "evidence_sources": ["bedrock_invocation_log", "cloudtrail"],
        },
    }
    indicators = extract_structural_indicators(ev)
    assert indicators["has_write_iam_scope"] is True
    assert indicators["has_multi_step_traces"] is True
    bp = indicators["behavioral_profile"]
    assert bp["inferred_behavior_class"] == "autonomous_agent"
    assert bp["behavior_confidence"] == 0.92
    assert bp["has_runtime_guardrail"] is False
    assert bp["observed_write_actions"] == ["PutItem"]
    assert bp["interleaved_tool_loops"] == 2
    assert bp["touched_pii_resources"] == ["truvanai-orders-live"]
    assert bp["iam_least_privilege_gap"] is True
    assert bp["read_then_llm_only"] == 0


def test_classify_heuristic_fallback_behavior_first_and_demotes_name_only_agent():
    # 1. autonomous_agent
    res_agent = classify_heuristic_fallback(
        {
            "manifest": {"workload_key": "worker-1", "name": "worker-1", "iam_permission_scope": "read_only"},
            "behavioral_profile": {
                "inferred_behavior_class": "autonomous_agent",
                "behavior_confidence": 0.91,
                "observed_write_actions": ["PutItem"],
                "interleaved_tool_loops": 2,
            },
        }
    )
    assert res_agent["is_ai"] is True
    assert res_agent["is_agent"] is True
    assert res_agent["ai_type"] == "autonomous_agent"

    # 2. rag_pipeline even when named *agent* -> demoted from autonomous agent
    res_rag = classify_heuristic_fallback(
        {
            "manifest": {
                "workload_key": "knowledge-agent",
                "name": "knowledge-agent",
                "aws_service": "bedrock-agent",
                "orchestration_pattern": "agent_loop",
                "iam_permission_scope": "read_write",
            },
            "tools_openapi": {"paths": {"/search": {}}},
            "behavioral_profile": {
                "inferred_behavior_class": "rag_pipeline",
                "behavior_confidence": 0.88,
                "read_then_llm_only": 3,
                "interleaved_tool_loops": 0,
            },
        }
    )
    assert res_rag["is_ai"] is True
    assert res_rag["is_agent"] is False
    assert res_rag["ai_type"] == "rag_pipeline"

    # 3. single_shot_llm even when named *agent* -> demoted from autonomous agent
    res_single = classify_heuristic_fallback(
        {
            "manifest": {
                "workload_key": "support-agent-bot",
                "name": "support-agent-bot",
                "orchestration_pattern": "autonomous_agent",
                "iam_permission_scope": "read_write",
            },
            "behavioral_profile": {
                "inferred_behavior_class": "single_shot_llm",
                "behavior_confidence": 0.85,
                "interleaved_tool_loops": 0,
            },
        }
    )
    assert res_single["is_ai"] is True
    assert res_single["is_agent"] is False
    assert res_single["ai_type"] == "single_shot_llm"

    # 4. non_ai even when named *agent* -> is_ai=False, is_agent=False
    res_non_ai = classify_heuristic_fallback(
        {
            "manifest": {
                "workload_key": "order-agent-rules",
                "name": "order-agent-rules",
                "orchestration_pattern": "agent_loop",
            },
            "behavioral_profile": {
                "inferred_behavior_class": "non_ai",
                "behavior_confidence": 0.90,
            },
        }
    )
    assert res_non_ai["is_ai"] is False
    assert res_non_ai["is_agent"] is False
    assert res_non_ai["ai_type"] == "non_ai"


def test_iso42001_behavioral_signals_a45_and_a6(test_settings):
    ev = {
        "manifest": {
            "workload_key": "live-lambda-order-sync-worker",
            "name": "order-sync-worker",
            "owner_email": "ml@truvanai.dev",
            "iam_permission_scope": "read_write",
            "monitoring_enabled": True,
            "guardrails_configured": [],
            "data_sources": ["dynamodb://orders"],
            "intended_use": "Sync orders",
            "vendor_name": "Anthropic",
        },
        "behavioral_profile": {
            "inferred_behavior_class": "autonomous_agent",
            "behavior_confidence": 0.92,
            "has_runtime_guardrail": False,
            "observed_aws_actions": ["GetItem", "InvokeModel"],
            "observed_write_actions": [],
            "interleaved_tool_loops": 1,
            "touched_pii_resources": [],
            "iam_least_privilege_gap": True,
            "read_then_llm_only": 0,
        },
    }
    indicators = extract_structural_indicators(ev)
    matrix = build_iso42001_controls_matrix(ev["manifest"], indicators)
    assert matrix["A.4.5"]["status"] == "fail"
    assert "least-privilege" in matrix["A.4.5"]["evidence"].lower()
    assert matrix["A.6.2"]["status"] == "partial"
    assert "guardrail" in matrix["A.6.2"]["evidence"].lower()

    _score, gaps = compute_iso42001_audit(ev["manifest"], indicators)
    clauses = [g["clause"] for g in gaps]
    assert any("A.4.5" in c for c in clauses)
    assert any("A.6" in c for c in clauses)

    # Also verify full offline classify_and_recommend preserves behavioral_profile in agent_indicators
    res = classify_and_recommend(ev, test_settings)
    assert res["is_agent"] is True
    assert res["agent_indicators"]["behavioral_profile"]["iam_least_privilege_gap"] is True


def test_gemini_prompt_includes_behavioral_profile_and_behavior_first_rule():
    rubric = _build_audit_rubric_header()
    assert "BEHAVIOR-FIRST RULE" in rubric
    assert "behavioral_profile" in rubric

    ev = {
        "workload_key": "demo",
        "manifest": {"name": "demo-agent"},
        "behavioral_profile": {"inferred_behavior_class": "single_shot_llm", "behavior_confidence": 0.85},
    }
    indicators = extract_structural_indicators(ev)
    block = _compact_evidence_block(ev, indicators)
    assert block["behavioral_profile"]["inferred_behavior_class"] == "single_shot_llm"


def test_is_high_confidence_behavioral_short_circuit_and_crawler_skips_gemini():
    from backend.agents.classifier import is_high_confidence_behavioral

    assert is_high_confidence_behavioral(
        {"behavioral_profile": {"inferred_behavior_class": "autonomous_agent", "behavior_confidence": 0.92}},
        threshold=0.8,
    ) is True
    assert is_high_confidence_behavioral(
        {"behavioral_profile": {"inferred_behavior_class": "autonomous_agent", "behavior_confidence": 0.72}},
        threshold=0.8,
    ) is False
    assert is_high_confidence_behavioral({"manifest": {"name": "no-telemetry"}}, threshold=0.8) is False

    det = classify_heuristic_fallback(
        {
            "manifest": {"workload_key": "worker-x", "name": "worker-x"},
            "behavioral_profile": {"inferred_behavior_class": "autonomous_agent", "behavior_confidence": 0.95, "interleaved_tool_loops": 2},
        },
        classification_source="behavioral_deterministic",
    )
    assert det["classification_source"] == "behavioral_deterministic"
    assert det["is_agent"] is True
