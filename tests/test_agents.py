"""Tests for Crawler Agent, Observability Agent, Drift Detection, and Anomaly Summarization."""

from __future__ import annotations

from backend.agents.crawler_agent import run_crawler_agent
from backend.agents.observability_agent import detect_span_anomalies, run_observability_agent
from backend.aws.eventbridge_trigger import process_eventbridge_event
from backend.db.models import AIRegistry, AgentTelemetry
from backend.telemetry.otel_exporter import create_tracer
from tests.conftest import FakeBotoSession


def test_crawler_and_observability_pipeline_with_real_otel(db_session_factory, test_settings):
    fake_aws = FakeBotoSession()
    crawler_tracer, crawler_provider = create_tracer("truvanai-crawler", db_session_factory)
    crawl_res = run_crawler_agent(
        session_factory=db_session_factory,
        settings=test_settings,
        tracer=crawler_tracer,
        boto_session=fake_aws,
    )
    crawler_provider.shutdown()

    assert crawl_res["discovered_count"] == 12
    assert crawl_res["agents_count"] == 7
    assert crawl_res["non_agents_count"] == 5
    assert crawl_res["ssm_synced_count"] == 12
    assert crawl_res["cloudwatch_active_count"] == 12
    assert crawl_res["config_drift_count"] == 2
    assert len(crawl_res["trace_id"]) == 32
    # Live Bedrock/SageMaker/Lambda simulated AccessDenied should degrade gracefully into warnings
    assert len(crawl_res["warnings"]) >= 1

    obs_tracer, obs_provider = create_tracer("truvanai-observer", db_session_factory)
    obs_res = run_observability_agent(
        session_factory=db_session_factory,
        settings=test_settings,
        tracer=obs_tracer,
        boto_session=fake_aws,
    )
    obs_provider.shutdown()

    assert obs_res["traces_processed"] >= 23
    assert obs_res["spans_ingested"] >= 45
    assert obs_res["anomalies_detected"] >= 9
    assert obs_res["anomaly_summaries_generated"] >= 6
    assert obs_res["cloudwatch_groups_scanned"] == 12
    assert obs_res["total_cost_usd"] > 0.0

    db = db_session_factory()
    try:
        # 12 AWS workloads + 2 self-dogfooded TruvanAI governance agents
        assert db.query(AIRegistry).count() == 14
        assert (
            db.query(AIRegistry).filter(AIRegistry.discovery_source == "self_dogfood").count() == 2
        )
        # Zero orphan telemetry spans (every Crawler, Observer, and workload span is linked to system_id)
        assert db.query(AgentTelemetry).filter(AgentTelemetry.system_id.is_(None)).count() == 0

        # Verify live SSM drift detection & Annex A control matrix
        drifted = db.query(AIRegistry).filter(AIRegistry.config_drift_detected.is_(True)).all()
        assert {r.workload_key for r in drifted} == {
            "secops-incident-responder",
            "hr-resume-screening-agent",
        }
        for r in drifted:
            assert r.ssm_parameter_arn.startswith("arn:aws:ssm:")
            assert r.cloudwatch_log_group == f"/truvanai/ai/{r.workload_key}"
            assert r.last_cloudwatch_event_at is not None
            assert r.drift_details
            assert "A.6.2" in r.iso42001_controls_matrix

        all_spans = db.query(AgentTelemetry).all()
        flags = {row.behavior_anomaly_flag for row in all_spans if row.behavior_anomaly_flag != "none"}
        assert "tool_loop" in flags
        assert "unauthorized_action" in flags
        assert "pii_leak_risk" in flags
        assert "token_spike" in flags
        assert "high_latency" in flags

        # Verify anomalous spans carry executive anomaly_summary & enriched OTel metrics
        anomalous_rows = [r for r in all_spans if r.behavior_anomaly_flag != "none"]
        assert all(bool(r.anomaly_summary) for r in anomalous_rows)
        assert any(r.ttft_ms > 0.0 and r.tokens_per_second > 0.0 for r in all_spans)
        assert any(r.policy_violated for r in anomalous_rows)
        assert any(r.cloudwatch_log_stream for r in anomalous_rows)

        # Verify Crawler & Observer agents themselves emitted live OTel spans into agent_telemetry
        agent_names = {row.agent_name for row in all_spans}
        assert "TruvanAI-Crawler" in agent_names
        assert "TruvanAI-Observer" in agent_names

        # Verify heuristic crawler spans record 0 real LLM tokens and $0.00 cost
        crawler_chat_spans = (
            db.query(AgentTelemetry)
            .filter(
                AgentTelemetry.agent_name == "TruvanAI-Crawler",
                AgentTelemetry.operation_name == "chat",
            )
            .all()
        )
        assert len(crawler_chat_spans) == 12
        for sp in crawler_chat_spans:
            assert sp.input_tokens == 0
            assert sp.output_tokens == 0
            assert sp.estimated_cost_usd == 0.0
            assert sp.provider_name == "truvanai.heuristic"
    finally:
        db.close()


def test_detect_span_anomalies_flags_unhandled_execution_error():
    spans = [
        {
            "span_id": "err1",
            "operation_name": "execute_tool",
            "tool_name": "query_db",
            "status_code": "ERROR",
            "error_type": "ConnectionTimeout",
            "retry_count": 0,
            "duration_ms": 320.0,
        }
    ]
    analyzed = detect_span_anomalies(spans)
    assert analyzed[0]["behavior_anomaly_flag"] == "execution_error"


def test_detect_span_anomalies_guardrail_violation_classification():
    spans = [
        {
            "span_id": "gr-inj",
            "operation_name": "chat",
            "guardrail_triggered": True,
            "guardrail_reason": "Prompt injection attempt blocked by Bedrock Guardrails",
        },
        {
            "span_id": "gr-tox",
            "operation_name": "chat",
            "guardrail_triggered": True,
            "guardrail_reason": "Toxicity filter triggered on output",
        },
        {
            "span_id": "gr-pii",
            "operation_name": "chat",
            "guardrail_triggered": True,
            "guardrail_reason": "SSN PII detected and redacted",
        },
        {
            "span_id": "gr-iam",
            "operation_name": "execute_tool",
            "guardrail_triggered": True,
            "guardrail_reason": "IAM privilege escalation blocked by SCP",
        },
    ]
    analyzed = detect_span_anomalies(spans)
    assert analyzed[0]["behavior_anomaly_flag"] == "guardrail_violation"
    assert analyzed[1]["behavior_anomaly_flag"] == "guardrail_violation"
    assert analyzed[2]["behavior_anomaly_flag"] == "pii_leak_risk"
    assert analyzed[3]["behavior_anomaly_flag"] == "unauthorized_action"


def test_eventbridge_ssm_drift_reaudit_is_idempotent(db_session_factory, test_settings):
    db = db_session_factory()
    gemini_gap = {
        "clause": "Annex A.8",
        "severity": "medium",
        "gap": "Custom Gemini finding: missing adversarial red-team report.",
        "remediation": "Run quarterly red-team evaluation.",
    }
    try:
        db.add(
            AIRegistry(
                workload_key="payments-agent",
                name="PaymentsAgent",
                owner_email="ml-ops@truvanai.example",
                risk_tier="medium",
                impact_assessment_status="approved",
                pii_exposure=False,
                human_oversight_mechanism="Slack approval gate",
                guardrails_configured=["bedrock-guardrail-v1"],
                monitoring_enabled=True,
                data_sources=["s3://payments-kb/docs"],
                iam_permission_scope="read_write",
                intended_use="Automate invoice reconciliation",
                vendor_name="Anthropic",
                data_classification="internal",
                current_model="claude-3-5-sonnet",
                compliance_score=100,
                compliance_gaps=[gemini_gap],
                iso42001_controls_matrix={
                    "A.6.2": {"name": "Monitoring & Config Drift Control", "status": "pass", "evidence": "OK"}
                },
                config_drift_detected=False,
                drift_details="",
                agent_indicators={"has_write_iam_scope": True},
            )
        )
        db.commit()
    finally:
        db.close()

    def _make_put_param_event(event_id: str, model_name: str):
        return {
            "id": event_id,
            "source": "aws.ssm",
            "region": "ap-southeast-2",
            "account": "123456789012",
            "detail": {
                "eventName": "PutParameter",
                "eventSource": "ssm.amazonaws.com",
                "requestParameters": {
                    "name": "/truvanai/ai-workloads/payments-agent/config",
                    "value": f'{{"current_model": "{model_name}"}}',
                },
                "userIdentity": {"arn": "arn:aws:iam::123456789012:user/ops"},
            },
        }

    tracer, provider = create_tracer("truvanai-eventbridge-test", db_session_factory)
    res1 = process_eventbridge_event(
        _make_put_param_event("evt-drift-1", "claude-3-opus"),
        db_session_factory,
        settings=test_settings,
        tracer=tracer,
    )
    assert res1["event"]["action_taken"] == "re_audited_drift"

    db = db_session_factory()
    try:
        row1 = db.query(AIRegistry).filter_by(workload_key="payments-agent").first()
        assert row1 is not None
        assert row1.config_drift_detected is True
        score_after_first = row1.compliance_score
        assert score_after_first == 90
        assert row1.iso42001_controls_matrix["A.6.2"]["status"] == "partial"
        assert "claude-3-opus" in row1.iso42001_controls_matrix["A.6.2"]["evidence"]
        drift_gaps_1 = [g for g in row1.compliance_gaps if "configuration drift detected" in g["gap"].lower()]
        assert len(drift_gaps_1) == 1
        assert any(g["gap"] == gemini_gap["gap"] for g in row1.compliance_gaps)
    finally:
        db.close()

    # Repeated PutParameter drift event must NOT drain compliance_score or duplicate drift gaps
    res2 = process_eventbridge_event(
        _make_put_param_event("evt-drift-2", "gpt-4o"),
        db_session_factory,
        settings=test_settings,
        tracer=tracer,
    )
    provider.shutdown()
    assert res2["event"]["action_taken"] == "re_audited_drift"

    db = db_session_factory()
    try:
        row2 = db.query(AIRegistry).filter_by(workload_key="payments-agent").first()
        assert row2 is not None
        assert row2.compliance_score == score_after_first
        assert row2.iso42001_controls_matrix["A.6.2"]["status"] == "partial"
        assert "gpt-4o" in row2.iso42001_controls_matrix["A.6.2"]["evidence"]
        drift_gaps_2 = [g for g in row2.compliance_gaps if "configuration drift detected" in g["gap"].lower()]
        assert len(drift_gaps_2) == 1
        assert any(g["gap"] == gemini_gap["gap"] for g in row2.compliance_gaps)
    finally:
        db.close()


def test_unified_estimated_ttft_flag_in_otel_exporter(db_session_factory):
    from opentelemetry.trace import SpanKind

    tracer, provider = create_tracer("ttft-test", db_session_factory)
    with tracer.start_as_current_span(
        "chat estimated-ttft",
        kind=SpanKind.CLIENT,
        attributes={
            "gen_ai.operation.name": "chat",
            "gen_ai.request.model": "claude-3-5-sonnet",
            "gen_ai.usage.input_tokens": 100,
            "gen_ai.usage.output_tokens": 50,
            "truvanai.step_index": 0,
        },
    ):
        pass

    with tracer.start_as_current_span(
        "chat explicit-ttft",
        kind=SpanKind.CLIENT,
        attributes={
            "gen_ai.operation.name": "chat",
            "gen_ai.request.model": "claude-3-5-sonnet",
            "gen_ai.usage.input_tokens": 100,
            "gen_ai.usage.output_tokens": 50,
            "gen_ai.server.time_to_first_token_ms": 123.4,
            "truvanai.step_index": 1,
        },
    ):
        pass
    provider.shutdown()

    db = db_session_factory()
    try:
        rows = db.query(AgentTelemetry).order_by(AgentTelemetry.step_index.asc()).all()
        assert len(rows) == 2
        est_row, exp_row = rows
        if est_row.duration_ms > 0.0:
            assert est_row.ttft_ms == round(min(est_row.duration_ms * 0.25, 800.0), 2)
            assert est_row.attributes_json.get("truvanai.ttft_estimated") is True
        assert exp_row.ttft_ms == 123.4
        assert "truvanai.ttft_estimated" not in exp_row.attributes_json
    finally:
        db.close()


def test_observability_agent_parallel_and_api_projections(db_session_factory, test_settings):
    from fastapi.testclient import TestClient

    from backend.api.main import create_app

    fake_aws = FakeBotoSession()
    obs_tracer, obs_provider = create_tracer("truvanai-observer", db_session_factory)
    obs_res1 = run_observability_agent(
        session_factory=db_session_factory,
        settings=test_settings,
        tracer=obs_tracer,
        boto_session=fake_aws,
    )
    obs_res2 = run_observability_agent(
        session_factory=db_session_factory,
        settings=test_settings,
        tracer=obs_tracer,
        boto_session=fake_aws,
    )
    obs_provider.shutdown()

    assert obs_res1["traces_processed"] >= 23
    assert obs_res1["spans_ingested"] >= 45
    assert obs_res1["anomalies_detected"] >= 9
    assert obs_res1["anomaly_summaries_generated"] >= 6
    assert obs_res1["cloudwatch_groups_scanned"] == 12
    assert obs_res1["total_cost_usd"] > 0.0
    # Second run reuses cached anomaly summaries
    assert obs_res2["summaries_cached_count"] == obs_res1["anomaly_summaries_generated"]
    assert obs_res2["anomaly_summaries_generated"] == 0

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    ov = client.get("/api/overview")
    assert ov.status_code == 200
    assert ov.json()["kpis"]["total_spans"] >= 45
    assert ov.json()["kpis"]["total_anomalies"] >= 9
    assert len(ov.json()["recent_anomalies"]) <= 10

    traces = client.get("/api/telemetry/traces?limit=50")
    assert traces.status_code == 200
    devops_trace = next(
        t for t in traces.json() if t["trace_id"] == "44444444444444444444444444440001"
    )
    assert devops_trace["total_input_tokens"] == 2900
    assert devops_trace["total_output_tokens"] == 480

    metrics = client.get("/api/telemetry/metrics")
    assert metrics.status_code == 200
    assert len(metrics.json()["tool_frequency"]) >= 5

    recs = client.get("/api/recommendations")
    assert recs.status_code == 200
