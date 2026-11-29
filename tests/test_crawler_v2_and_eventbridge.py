"""Phase 3 tests for Crawler v2 (batching, incremental hash caching, wild discovery, stale reconciliation) and EventBridge trigger."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace

from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from backend.agents.classifier import (
    classify_and_recommend,
    compute_evidence_hash,
    extract_structural_indicators,
)
from backend.agents.crawler_agent import run_crawler_agent
from backend.agents.observability_agent import run_observability_agent
from backend.api.main import create_app
from backend.aws.mock_catalog import build_mock_workloads
from backend.config import Settings
from backend.db.models import AIRegistry, AgentTelemetry
from backend.telemetry.otel_exporter import create_tracer
from tests.conftest import FakeBotoSession


def test_finops_guardrails_prevent_literal_catalog_and_more_expensive_models():
    """Verify classical ML keeps exact current_model and FinOps guardrail prevents more-expensive model recommendations."""
    workloads = build_mock_workloads("123456789012", "ap-southeast-2")
    xgb_w = next(w for w in workloads if w["workload_key"] == "support-ticket-classifier")
    rfp_w = next(w for w in workloads if w["workload_key"] == "sales-rfp-drafting-agent")

    class BadFinOpsModels:
        def generate_content(self, *, model, contents, config):
            if "support-ticket-classifier" in contents:
                payload = {
                    "is_agent": False,
                    "ai_type": "ml_classifier",
                    "autonomy_level": "human_in_loop",
                    "classification_confidence": 0.99,
                    "classification_rationale": "XGBoost classifier",
                    "risk_tier": "low",
                    "eu_ai_act_category": "minimal_risk",
                    "recommended_model": "xgboost/lightgbm/prophet",
                    "recommendation_rationale": "Keep classical ML",
                    "estimated_cost_savings_pct": 12.0,
                    "task_complexity_tier": "simple",
                    "additional_compliance_gaps": [],
                }
            else:
                # Deliberately recommends claude-3-5-sonnet ($3/$15) over gpt-4o ($2.50/$10)
                payload = {
                    "is_agent": True,
                    "ai_type": "autonomous_agent",
                    "autonomy_level": "human_on_loop",
                    "classification_confidence": 0.95,
                    "classification_rationale": "RFP agent",
                    "risk_tier": "medium",
                    "eu_ai_act_category": "limited_risk",
                    "recommended_model": "claude-3-5-sonnet",
                    "recommendation_rationale": "Try sonnet",
                    "estimated_cost_savings_pct": 50.0,
                    "task_complexity_tier": "complex_reasoning",
                    "additional_compliance_gaps": [],
                }
            return SimpleNamespace(
                text=json.dumps(payload),
                model_version="gemini-3.5-flash-lite",
                usage_metadata=SimpleNamespace(prompt_token_count=300, candidates_token_count=120),
            )

    cfg = Settings(gemini_api_key="test-key", gemini_model="gemini-3.5-flash-lite")
    fake_client = SimpleNamespace(models=BadFinOpsModels())

    xgb_res = classify_and_recommend({"manifest": xgb_w["manifest"]}, cfg, genai_client=fake_client)
    assert xgb_res["recommended_model"] == "xgboost-v2.1"
    assert xgb_res["estimated_cost_savings_pct"] == 0.0

    rfp_res = classify_and_recommend({"manifest": rfp_w["manifest"]}, cfg, genai_client=fake_client)
    assert rfp_res["recommended_model"] == "gemini-3.5-flash"
    assert rfp_res["estimated_cost_savings_pct"] > 50.0


def test_micro_batched_classification_and_incremental_hash_cache(db_session_factory, monkeypatch):
    """Cold crawl uses 3 batched Gemini calls (batch_size=5 for 12 workloads); warm crawl uses 0 Gemini calls!"""
    call_counter = {"count": 0}

    class FakeBatchModels:
        def generate_content(self, *, model, contents, config):
            call_counter["count"] += 1
            # Extract workload_keys from JSON payload inside prompt
            if "<UNTRUSTED_EVIDENCE>" in contents:
                raw_json = contents.split("<UNTRUSTED_EVIDENCE>", 1)[1].split("</UNTRUSTED_EVIDENCE>", 1)[0].strip()
            else:
                raw_json = contents.split("WORKLOADS_BATCH:\n", 1)[1].strip()
            blocks = json.loads(raw_json)
            items = []
            for b in blocks:
                man = b["manifest"]
                is_ag = bool(b["structural_indicators"]["agent_signal_score"] >= 3)
                items.append(
                    {
                        "workload_key": b["workload_key"],
                        "is_agent": is_ag,
                        "ai_type": "autonomous_agent" if is_ag else "single_shot_llm",
                        "autonomy_level": "human_on_loop" if is_ag else "human_in_loop",
                        "classification_confidence": 0.94,
                        "classification_rationale": "Batched Gemini classification.",
                        "risk_tier": man.get("risk_tier", "medium"),
                        "eu_ai_act_category": man.get("eu_ai_act_category", "limited_risk"),
                        "recommended_model": "gemini-3.5-flash-lite",
                        "recommendation_rationale": "Cost-optimal tier.",
                        "estimated_cost_savings_pct": 80.0,
                        "task_complexity_tier": "moderate",
                        "additional_compliance_gaps": [],
                    }
                )
            return SimpleNamespace(
                text=json.dumps({"items": items}),
                model_version="gemini-3.5-flash-lite",
                usage_metadata=SimpleNamespace(prompt_token_count=900, candidates_token_count=350),
            )

    import google.genai as genai_mod

    monkeypatch.setattr(genai_mod, "Client", lambda api_key: SimpleNamespace(models=FakeBatchModels()))

    cfg = Settings(
        aws_access_key_id="AKIA_TEST",
        aws_secret_access_key="SECRET_TEST",
        aws_region="ap-southeast-2",
        database_url="sqlite:///:memory:",
        gemini_api_key="fake-gemini-key",
        gemini_model="gemini-3.5-flash-lite",
    )
    fake_aws = FakeBotoSession()

    # 1. Cold crawl -> 12 workloads -> 3 batched Gemini calls (5 + 5 + 2)
    t1, p1 = create_tracer("truvanai-crawler", db_session_factory)
    cold = run_crawler_agent(db_session_factory, cfg, tracer=t1, boto_session=fake_aws)
    p1.shutdown()

    assert cold["discovered_count"] == 12
    assert cold["reclassified_count"] == 12
    assert cold["cached_count"] == 0
    assert cold["gemini_calls_made"] == 3
    assert call_counter["count"] == 3

    # 2. Warm incremental crawl -> 12 cached, 0 Gemini calls!
    t2, p2 = create_tracer("truvanai-crawler", db_session_factory)
    warm = run_crawler_agent(db_session_factory, cfg, tracer=t2, boto_session=fake_aws)
    p2.shutdown()

    assert warm["discovered_count"] == 12
    assert warm["cached_count"] == 12
    assert warm["reclassified_count"] == 0
    assert warm["gemini_calls_made"] == 0
    assert call_counter["count"] == 3

    # 3. Force reclassify -> 3 batched Gemini calls again
    t3, p3 = create_tracer("truvanai-crawler", db_session_factory)
    forced = run_crawler_agent(
        db_session_factory, cfg, tracer=t3, boto_session=fake_aws, force_reclassify=True
    )
    p3.shutdown()

    assert forced["reclassified_count"] == 12
    assert forced["cached_count"] == 0
    assert forced["gemini_calls_made"] == 3
    assert call_counter["count"] == 6


def test_wild_discovery_orphans_lambda_kb_and_stale_reconciliation(db_session_factory, test_settings):
    """Verify SSM orphan, CloudWatch orphan, wild AI Lambda (env key names only), Bedrock KB, and missing_in_aws reconciliation."""
    fake_aws = FakeBotoSession()

    # Inject an SSM-only orphan workload
    fake_aws._ssm._params.append(
        {
            "Name": "/truvanai/ai-workloads/rogue-ssm-bot/config",
            "ARN": "arn:aws:ssm:ap-southeast-2:123456789012:parameter/truvanai/ai-workloads/rogue-ssm-bot/config",
            "Value": json.dumps(
                {
                    "workload_key": "rogue-ssm-bot",
                    "name": "RogueSSMBot",
                    "current_model": "gpt-4o",
                    "aws_service": "lambda",
                    "iam_permission_scope": "read_write",
                }
            ),
        }
    )
    # Inject a CloudWatch-only orphan workload
    fake_aws._logs._groups.append({"logGroupName": "/truvanai/ai/rogue-cw-agent"})
    fake_aws._logs._events["/truvanai/ai/rogue-cw-agent"] = [
        {"timestamp": 1764200000000, "message": "rogue agent event"}
    ]

    # Inject live Lambda (with AI env var key name + secret value that must NEVER be stored) and Bedrock KB
    class WildLambdaClient:
        def list_functions(self, **_kwargs):
            return {
                "Functions": [
                    {
                        "FunctionName": "wild-rag-responder",
                        "FunctionArn": "arn:aws:lambda:ap-southeast-2:123456789012:function:wild-rag-responder",
                        "Runtime": "python3.11",
                        "Description": "Unregistered customer Q&A",
                        "Environment": {"Variables": {"OPENAI_API_KEY": "sk-SUPER-SECRET-NEVER-LOG"}},
                    }
                ]
            }

    class WildBedrockAgentClient:
        def list_agents(self, **_kwargs):
            return {"agentSummaries": []}

        def list_knowledge_bases(self, **_kwargs):
            return {
                "knowledgeBaseSummaries": [
                    {
                        "knowledgeBaseId": "KBWILD01",
                        "name": "WildProductDocsKB",
                        "description": "Live Bedrock KB",
                    }
                ]
            }

    orig_client = fake_aws.client

    def _custom_client(service_name: str, **kwargs):
        if service_name == "lambda":
            return WildLambdaClient()
        if service_name == "bedrock-agent":
            return WildBedrockAgentClient()
        return orig_client(service_name, **kwargs)

    fake_aws.client = _custom_client

    res1 = run_crawler_agent(db_session_factory, test_settings, boto_session=fake_aws)
    assert res1["discovered_count"] == 16  # 12 S3 + ssm_orphan + cw_orphan + wild lambda + wild KB

    db = db_session_factory()
    try:
        by_key = {r.workload_key: r for r in db.query(AIRegistry).all()}
        assert by_key["rogue-ssm-bot"].discovery_source == "ssm_orphan"
        assert by_key["rogue-cw-agent"].discovery_source == "cloudwatch_orphan"
        assert by_key["live-lambda-wild-rag-responder"].discovery_source == "live_aws_api"
        # Ensure secret env value was NEVER stored anywhere in description/manifest
        assert "sk-SUPER-SECRET-NEVER-LOG" not in by_key["live-lambda-wild-rag-responder"].description
        assert by_key["live-bedrock-kb-kbwild01"].discovery_source == "live_aws_api"
        assert by_key["live-bedrock-kb-kbwild01"].ai_type == "rag_pipeline"
    finally:
        db.close()

    # Now remove rogue-ssm-bot & rogue-cw-agent and re-crawl -> marked missing_in_aws!
    fake_aws._ssm._params = [p for p in fake_aws._ssm._params if "rogue-ssm-bot" not in p["Name"]]
    fake_aws._logs._groups = [g for g in fake_aws._logs._groups if "rogue-cw-agent" not in g["logGroupName"]]

    res2 = run_crawler_agent(db_session_factory, test_settings, boto_session=fake_aws)
    assert res2["missing_reconciled_count"] == 2

    db = db_session_factory()
    try:
        missing_row = db.query(AIRegistry).filter_by(workload_key="rogue-ssm-bot").first()
        assert missing_row is not None
        assert missing_row.lifecycle_status == "missing_in_aws"
        assert missing_row.missing_since is not None
    finally:
        db.close()


def test_observability_incremental_summary_cache(db_session_factory, test_settings):
    """Second observe run reuses persisted anomaly_summary without regenerating."""
    fake_aws = FakeBotoSession()
    run_crawler_agent(db_session_factory, test_settings, boto_session=fake_aws)

    r1 = run_observability_agent(db_session_factory, test_settings, boto_session=fake_aws)
    assert r1["anomaly_summaries_generated"] >= 6
    assert r1["summaries_cached_count"] == 0

    r2 = run_observability_agent(db_session_factory, test_settings, boto_session=fake_aws)
    assert r2["anomaly_summaries_generated"] == 0
    assert r2["summaries_cached_count"] >= 6


def test_eventbridge_api_trigger_and_non_agent_trace_filter(db_session_factory, test_settings):
    """Verify POST /api/events/aws-eventbridge, GET /api/events/recent, and non-agent workload_key trace filtering."""
    fake_aws = FakeBotoSession()
    run_crawler_agent(db_session_factory, test_settings, boto_session=fake_aws)
    run_observability_agent(db_session_factory, test_settings, boto_session=fake_aws)

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    # Non-agent trace filter by workload_key works (Bug fix from #28)
    na_traces = client.get("/api/telemetry/traces?agent_name=email-summarizer-endpoint")
    assert na_traces.status_code == 200
    assert len(na_traces.json()) >= 1

    # 1. EventBridge CreateAgent -> immediately upserts into ai_registry & logs aws_governance_events
    create_envelope = {
        "id": "evt-create-agent-001",
        "source": "aws.bedrock",
        "detail-type": "AWS API Call via CloudTrail",
        "region": "ap-southeast-2",
        "account": "872792314127",
        "detail": {
            "eventSource": "bedrock.amazonaws.com",
            "eventName": "CreateAgent",
            "userIdentity": {"arn": "arn:aws:iam::872792314127:user/star"},
            "requestParameters": {
                "agentName": "ProcurementApprovalAgent",
                "foundationModel": "claude-3-5-sonnet",
                "description": "Autonomous PO approval Bedrock agent",
            },
            "responseElements": {"agent": {"agentId": "AGPROC99", "agentName": "ProcurementApprovalAgent"}},
        },
    }
    resp = client.post("/api/events/aws-eventbridge", json=create_envelope)
    assert resp.status_code == 200
    body = resp.json()
    assert body["event"]["action_taken"] == "upserted_registry"
    assert body["affected_system"]["workload_key"] == "live-bedrock-agproc99"
    assert body["affected_system"]["is_agent"] is True

    # 2. EventBridge DeleteAgent -> marks workload missing_in_aws
    delete_envelope = {
        "id": "evt-delete-agent-002",
        "source": "aws.bedrock",
        "detail-type": "AWS API Call via CloudTrail",
        "region": "ap-southeast-2",
        "account": "872792314127",
        "detail": {
            "eventSource": "bedrock.amazonaws.com",
            "eventName": "DeleteAgent",
            "userIdentity": {"arn": "arn:aws:iam::872792314127:user/star"},
            "requestParameters": {"agentId": "AGPROC99"},
        },
    }
    del_resp = client.post("/api/events/aws-eventbridge", json=delete_envelope)
    assert del_resp.status_code == 200
    assert del_resp.json()["event"]["action_taken"] == "marked_missing"

    # 3. GET /api/events/recent returns both events
    recent = client.get("/api/events/recent")
    assert recent.status_code == 200
    assert len(recent.json()) == 2

    # 4. Overview reflects recent_eventbridge_events_count & missing_in_aws_count
    ov = client.get("/api/overview").json()
    assert ov["kpis"]["recent_eventbridge_events_count"] == 2
    assert ov["kpis"]["missing_in_aws_count"] == 1


def test_crawler_chat_span_wraps_real_gemini_call_duration(db_session_factory, monkeypatch):
    """Verify each OTel `chat` span wraps its actual Gemini generate_content() call for real duration & TPS."""

    class SlowFakeBatchModels:
        def generate_content(self, *, model, contents, config):
            time.sleep(0.03)  # 30ms simulated Gemini latency
            if "<UNTRUSTED_EVIDENCE>" in contents:
                raw_json = contents.split("<UNTRUSTED_EVIDENCE>", 1)[1].split("</UNTRUSTED_EVIDENCE>", 1)[0].strip()
            else:
                raw_json = contents.split("WORKLOADS_BATCH:\n", 1)[1].strip()
            blocks = json.loads(raw_json)
            items = [
                {
                    "workload_key": b["workload_key"],
                    "is_agent": bool(b["structural_indicators"]["agent_signal_score"] >= 3),
                    "ai_type": "autonomous_agent"
                    if b["structural_indicators"]["agent_signal_score"] >= 3
                    else "single_shot_llm",
                    "autonomy_level": "human_in_loop",
                    "classification_confidence": 0.92,
                    "classification_rationale": "Timed Gemini batch.",
                    "risk_tier": b["manifest"].get("risk_tier", "medium"),
                    "eu_ai_act_category": b["manifest"].get("eu_ai_act_category", "limited_risk"),
                    "recommended_model": "gemini-3.5-flash-lite",
                    "recommendation_rationale": "Optimal.",
                    "estimated_cost_savings_pct": 80.0,
                    "task_complexity_tier": "moderate",
                    "additional_compliance_gaps": [],
                }
                for b in blocks
            ]
            return SimpleNamespace(
                text=json.dumps({"items": items}),
                model_version="gemini-3.5-flash-lite",
                usage_metadata=SimpleNamespace(prompt_token_count=750, candidates_token_count=300),
            )

    import google.genai as genai_mod

    monkeypatch.setattr(genai_mod, "Client", lambda api_key: SimpleNamespace(models=SlowFakeBatchModels()))

    cfg = Settings(
        aws_access_key_id="AKIA_TEST",
        aws_secret_access_key="SECRET_TEST",
        aws_region="ap-southeast-2",
        database_url="sqlite:///:memory:",
        gemini_api_key="fake-gemini-key",
        gemini_model="gemini-3.5-flash-lite",
    )
    fake_aws = FakeBotoSession()
    tracer, provider = create_tracer("truvanai-crawler", db_session_factory)
    res = run_crawler_agent(db_session_factory, cfg, tracer=tracer, boto_session=fake_aws)
    provider.shutdown()

    assert res["gemini_calls_made"] == 3
    db = db_session_factory()
    try:
        chat_spans = (
            db.query(AgentTelemetry)
            .filter(AgentTelemetry.trace_id == res["trace_id"], AgentTelemetry.operation_name == "chat")
            .all()
        )
        assert len(chat_spans) == 3
        for sp in chat_spans:
            assert sp.duration_ms >= 20.0, f"Expected real >=20ms span duration, got {sp.duration_ms}"
            assert sp.input_tokens == 750
            assert sp.output_tokens == 300
            # Real TPS (~300 / 0.03s = ~10,000), not millions from a 0.05ms post-hoc span
            assert 0.0 < sp.tokens_per_second < 50_000.0
    finally:
        db.close()


def test_telemetry_hash_invalidation_and_bucket_stability(test_settings):
    """Acquiring runtime telemetry invalidates evidence_hash once; minor in-bucket jitter stays cached."""
    workloads = build_mock_workloads("123456789012", "ap-southeast-2")
    w = workloads[0]
    base_ev = {"manifest": w["manifest"], "discovery_source": "s3_manifest"}
    indicators = extract_structural_indicators(base_ev)

    h_no_tel = compute_evidence_hash(base_ev, indicators, test_settings)

    ev_tel_1 = {
        **base_ev,
        "observed_telemetry": {
            "observed_spans": 5,
            "avg_input_tokens": 1120.0,  # bucket 1000
            "avg_output_tokens": 390.0,  # bucket 400
            "p95_duration_ms": 1200.0,  # bucket 1000
            "loop_count": 0,
            "anomaly_count": 0,
        },
    }
    h_tel_1 = compute_evidence_hash(ev_tel_1, indicators, test_settings)
    assert h_tel_1 != h_no_tel

    # Minor jitter within the same buckets -> identical hash (no cache thrashing)
    ev_tel_jitter = {
        **base_ev,
        "observed_telemetry": {
            "observed_spans": 8,
            "avg_input_tokens": 1180.0,  # still bucket 1000
            "avg_output_tokens": 410.0,  # still bucket 400
            "p95_duration_ms": 1150.0,  # still bucket 1000
            "loop_count": 0,
            "anomaly_count": 0,
        },
    }
    assert compute_evidence_hash(ev_tel_jitter, indicators, test_settings) == h_tel_1

    # Significant shift (loop detected) -> invalidates hash for FinOps/governance re-eval
    ev_tel_loop = {
        **ev_tel_1,
        "observed_telemetry": {**ev_tel_1["observed_telemetry"], "loop_count": 2},
    }
    assert compute_evidence_hash(ev_tel_loop, indicators, test_settings) != h_tel_1


def test_s3_etag_warm_skip_zero_get_objects_and_invalidation(db_session_factory, monkeypatch):
    """Warm crawl with unchanged S3 ETags + SSM config performs 0 S3 GetObjects; ETag or SSM change re-fetches."""

    class FakeBatchModels:
        def generate_content(self, *, model, contents, config):
            if "<UNTRUSTED_EVIDENCE>" in contents:
                raw_json = contents.split("<UNTRUSTED_EVIDENCE>", 1)[1].split("</UNTRUSTED_EVIDENCE>", 1)[0].strip()
            else:
                raw_json = contents.split("WORKLOADS_BATCH:\n", 1)[1].strip()
            blocks = json.loads(raw_json)
            items = [
                {
                    "workload_key": b["workload_key"],
                    "is_agent": bool(b["structural_indicators"]["agent_signal_score"] >= 3),
                    "ai_type": "autonomous_agent"
                    if b["structural_indicators"]["agent_signal_score"] >= 3
                    else "single_shot_llm",
                    "autonomy_level": "human_in_loop",
                    "classification_confidence": 0.93,
                    "classification_rationale": "ETag test.",
                    "risk_tier": b["manifest"].get("risk_tier", "medium"),
                    "eu_ai_act_category": b["manifest"].get("eu_ai_act_category", "limited_risk"),
                    "recommended_model": "gemini-3.5-flash-lite",
                    "recommendation_rationale": "Optimal.",
                    "estimated_cost_savings_pct": 80.0,
                    "task_complexity_tier": "moderate",
                    "additional_compliance_gaps": [],
                }
                for b in blocks
            ]
            return SimpleNamespace(
                text=json.dumps({"items": items}),
                model_version="gemini-3.5-flash-lite",
                usage_metadata=SimpleNamespace(prompt_token_count=500, candidates_token_count=200),
            )

    import google.genai as genai_mod

    monkeypatch.setattr(genai_mod, "Client", lambda api_key: SimpleNamespace(models=FakeBatchModels()))

    fake_aws = FakeBotoSession()
    etag_map = {k: f'"etag-{idx:04d}"' for idx, k in enumerate(sorted(fake_aws._s3.objects.keys()))}
    get_object_calls: list[str] = []

    class ETagCountingS3Client:
        def __init__(self, inner):
            self._inner = inner

        def get_paginator(self, name: str):
            assert name == "list_objects_v2"
            inner_objects = self._inner.objects

            class _Pag:
                def paginate(self, **_kwargs):
                    yield {
                        "Contents": [
                            {"Key": k, "ETag": etag_map[k], "Size": 512}
                            for k in sorted(inner_objects.keys())
                        ]
                    }

            return _Pag()

        def get_object(self, Bucket: str, Key: str):
            get_object_calls.append(Key)
            return self._inner.get_object(Bucket=Bucket, Key=Key)

    fake_aws._s3 = ETagCountingS3Client(fake_aws._s3)

    cfg = Settings(
        aws_access_key_id="AKIA_TEST",
        aws_secret_access_key="SECRET_TEST",
        aws_region="ap-southeast-2",
        database_url="sqlite:///:memory:",
        gemini_api_key="fake-gemini-key",
        gemini_model="gemini-3.5-flash-lite",
    )

    # 1. Cold crawl downloads all S3 artifacts and persists s3_etag_hash
    cold = run_crawler_agent(db_session_factory, cfg, boto_session=fake_aws)
    assert cold["discovered_count"] == 12
    assert cold["s3_etag_skipped_count"] == 0
    assert len(get_object_calls) > 0

    # 2. Warm crawl: 0 S3 GetObjects and 0 Gemini calls!
    get_object_calls.clear()
    warm = run_crawler_agent(db_session_factory, cfg, boto_session=fake_aws)
    assert warm["discovered_count"] == 12
    assert warm["cached_count"] == 12
    assert warm["s3_etag_skipped_count"] == 12
    assert warm["gemini_calls_made"] == 0
    assert len(get_object_calls) == 0

    # 3. Mutate 1 workload's ETag -> only that workload's S3 objects are re-downloaded!
    target_key = "workloads/email-summarizer-endpoint/manifest.json"
    etag_map[target_key] = '"etag-updated-9999"'
    warm_changed = run_crawler_agent(db_session_factory, cfg, boto_session=fake_aws)
    assert warm_changed["s3_etag_skipped_count"] == 11
    assert any("email-summarizer-endpoint" in k for k in get_object_calls)
    assert all("email-summarizer-endpoint" in k for k in get_object_calls)


def test_collector_gated_stale_reconciliation_prevents_false_missing(db_session_factory, test_settings):
    """Transient SSM or Lambda ClientError must NOT false-mark ssm_orphan or live_aws_api rows as missing_in_aws."""
    fake_aws = FakeBotoSession()
    fake_aws._ssm._params.append(
        {
            "Name": "/truvanai/ai-workloads/transient-ssm-bot/config",
            "ARN": "arn:aws:ssm:ap-southeast-2:123456789012:parameter/truvanai/ai-workloads/transient-ssm-bot/config",
            "Value": json.dumps({"workload_key": "transient-ssm-bot", "name": "TransientSSMBot", "current_model": "gpt-4o"}),
        }
    )

    class StrandsLambdaClient:
        def list_functions(self, **_kwargs):
            return {
                "Functions": [
                    {
                        "FunctionName": "strands-triage-worker",
                        "FunctionArn": "arn:aws:lambda:ap-southeast-2:123456789012:function:strands-triage-worker",
                        "Runtime": "python3.12",
                        "Description": "AWS Strands autonomous triage worker",
                        "Environment": {"Variables": {"BEDROCK_MODEL_ID": "claude-3-5-sonnet"}},
                    }
                ]
            }

    orig_client = fake_aws.client
    fake_aws.client = lambda svc, **kw: StrandsLambdaClient() if svc == "lambda" else orig_client(svc, **kw)

    r1 = run_crawler_agent(db_session_factory, test_settings, boto_session=fake_aws)
    assert r1["discovered_count"] == 14

    db = db_session_factory()
    try:
        lam_row = db.query(AIRegistry).filter_by(workload_key="live-lambda-strands-triage-worker").first()
        assert lam_row is not None
        assert lam_row.is_agent is True
    finally:
        db.close()

    # Simulate transient ClientError on BOTH SSM and Lambda while S3 still succeeds
    class FailingClient:
        def get_paginator(self, _name):
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "Rate exceeded"}}, "Paginate")

        def list_functions(self, **_kwargs):
            raise ClientError({"Error": {"Code": "ServiceException", "Message": "Transient outage"}}, "ListFunctions")

    failing = FailingClient()
    fake_aws.client = lambda svc, **kw: failing if svc in ("ssm", "lambda") else orig_client(svc, **kw)

    r2 = run_crawler_agent(db_session_factory, test_settings, boto_session=fake_aws)
    assert r2["missing_reconciled_count"] == 0

    db = db_session_factory()
    try:
        ssm_row = db.query(AIRegistry).filter_by(workload_key="transient-ssm-bot").first()
        lam_row = db.query(AIRegistry).filter_by(workload_key="live-lambda-strands-triage-worker").first()
        assert ssm_row is not None and ssm_row.lifecycle_status != "missing_in_aws"
        assert lam_row is not None and lam_row.lifecycle_status != "missing_in_aws"
    finally:
        db.close()
