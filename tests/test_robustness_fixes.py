"""Targeted tests verifying robustness, scalability, and Vercel-hosting fixes."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from fastapi.testclient import TestClient
from sqlalchemy import event

from backend.agents.observability_agent import detect_span_anomalies, run_observability_agent
from backend.aws.eventbridge_trigger import ensure_eventbridge_rule, process_eventbridge_event
from backend.api.main import create_app
from backend.config import Settings
from backend.db.models import AIRegistry, AgentTelemetry, AWSGovernanceEvent, S3IngestionWatermark
from tests.conftest import FakeBotoSession, FakeLogsClient, FakeS3Client


def test_frontend_app_has_no_hardcoded_real_aws_account() -> None:
    app_tsx = Path("frontend/src/App.tsx").read_text(encoding="utf-8")
    assert "872792314127" not in app_tsx
    assert "000000000000" in app_tsx


def test_eventbridge_id_length_422_and_defensive_truncation(db_session_factory) -> None:
    cfg = Settings(
        database_url="sqlite:///:memory:",
        aws_default_region="ap-southeast-2",
        gemini_api_key="",
    )
    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    over_id = "e" * 65
    resp = client.post(
        "/api/events/aws-eventbridge",
        json={
            "id": over_id,
            "source": "aws.ssm",
            "detail-type": "AWS API Call via CloudTrail",
            "region": "ap-southeast-2",
            "detail": {"eventName": "PutParameter", "requestParameters": {"name": "/truvanai/ai-workloads/x/config"}},
        },
    )
    assert resp.status_code == 422

    # Direct invocation (e.g. CloudTrail poller) defensively truncates >64-char event_id
    long_id = "evt-" + ("x" * 90)
    res = process_eventbridge_event(
        envelope={
            "id": long_id,
            "source": "aws.bedrock",
            "detail-type": "AWS API Call via CloudTrail",
            "region": "ap-southeast-2",
            "detail": {
                "eventSource": "bedrock.amazonaws.com",
                "eventName": "CreateAgent",
                "requestParameters": {"agentName": "LongIdAgent", "foundationModel": "gemini-3.5-flash-lite"},
            },
        },
        session_factory=db_session_factory,
        settings=cfg,
    )
    ev_id = res["event"]["event_id"]
    assert len(ev_id) == 64
    with db_session_factory() as db:
        row = db.query(AWSGovernanceEvent).filter(AWSGovernanceEvent.event_id == ev_id).first()
        assert row is not None


def test_observer_isolates_malformed_numeric_span_and_falls_back_on_batch_error(
    db_session_factory, monkeypatch
) -> None:
    spans_input = [
        {
            "span_id": "sp-valid-1",
            "trace_id": "tr-malformed-1",
            "operation_name": "chat",
            "agent_name": "MalformedTestAgent",
            "request_model": "gemini-3.5-flash-lite",
            "response_model": "gemini-3.5-flash-lite",
            "input_tokens": 100,
            "output_tokens": 50,
            "duration_ms": 6200.0,  # high_latency anomaly
            "status_code": "OK",
        },
        {
            "span_id": "sp-bad-1",
            "trace_id": "tr-malformed-1",
            "operation_name": "chat",
            "agent_name": "MalformedTestAgent",
            "input_tokens": "not-an-int",
            "duration_ms": "bad-float",
            "status_code": "OK",
        },
    ]
    analyzed = detect_span_anomalies(spans_input)
    assert len(analyzed) == 2

    class _Failing429Models:
        def generate_content(self, **kwargs):
            raise RuntimeError("429 RESOURCE_EXHAUSTED")

    class _Failing429Client:
        models = _Failing429Models()

    fake_session = FakeBotoSession()
    fake_session._s3 = FakeS3Client(
        {
            "workloads/malformed-test/otel_traces/tr1.json": {
                "trace_id": "tr-malformed-1",
                "spans": spans_input,
            }
        }
    )
    fake_session._logs = FakeLogsClient([], {})
    cfg = Settings(
        database_url="sqlite:///:memory:",
        aws_default_region="ap-southeast-2",
        gemini_api_key="test-key",
        truvanai_s3_bucket="test-bucket",
    )
    monkeypatch.setattr(
        "backend.agents.observability_agent.genai.Client",
        lambda **_kw: _Failing429Client(),
    )
    result = run_observability_agent(
        session_factory=db_session_factory,
        settings=cfg,
        boto_session=fake_session,
    )
    assert result["skipped_malformed_spans"] == 1
    assert result["spans_ingested"] == 1
    assert result["gemini_summaries_count"] == 0
    assert result["anomaly_summaries_generated"] == 1

    with db_session_factory() as db:
        saved = db.query(AgentTelemetry).filter(AgentTelemetry.span_id == "sp-valid-1").first()
        assert saved is not None
        assert saved.anomaly_summary and "high_latency" in saved.anomaly_summary


def test_observer_uses_s3_ingestion_watermark_without_attributes_json_scan(
    db_session_factory,
) -> None:
    fake_session = FakeBotoSession()
    fake_session._s3 = FakeS3Client(
        {
            "workloads/wm-test/otel_traces/tr1.json": {
                "trace_id": "tr-wm-1",
                "spans": [
                    {
                        "span_id": "sp-wm-1",
                        "trace_id": "tr-wm-1",
                        "operation_name": "chat",
                        "agent_name": "WatermarkAgent",
                        "input_tokens": 50,
                        "output_tokens": 20,
                        "duration_ms": 200.0,
                        "status_code": "OK",
                    }
                ],
            }
        }
    )
    fake_session._logs = FakeLogsClient([], {})
    cfg = Settings(
        database_url="sqlite:///:memory:",
        aws_default_region="ap-southeast-2",
        gemini_api_key="",
        truvanai_s3_bucket="test-bucket",
    )

    res1 = run_observability_agent(
        session_factory=db_session_factory,
        settings=cfg,
        boto_session=fake_session,
    )
    assert res1["spans_ingested"] == 1

    with db_session_factory() as db:
        wm = db.query(S3IngestionWatermark).filter(
            S3IngestionWatermark.s3_key == "workloads/wm-test/otel_traces/tr1.json"
        ).first()
        assert wm is not None
        assert wm.trace_id == "tr-wm-1"

    executed_sql: List[str] = []
    engine = db_session_factory().bind

    def _capture_sql(conn, cursor, statement, parameters, context, executemany):
        executed_sql.append(statement.lower())

    event.listen(engine, "before_cursor_execute", _capture_sql)
    try:
        res2 = run_observability_agent(
            session_factory=db_session_factory,
            settings=cfg,
            boto_session=fake_session,
        )
    finally:
        event.remove(engine, "before_cursor_execute", _capture_sql)

    assert res2["skipped_s3_objects"] >= 1
    assert any("from s3_ingestion_watermarks" in sql for sql in executed_sql)
    assert not any(
        sql.startswith("select") and "from agent_telemetry" in sql and "attributes_json" in sql
        for sql in executed_sql
    )


def test_overview_and_metrics_use_sql_group_by_and_avoid_double_count(
    db_session_factory,
) -> None:
    now = datetime.now(timezone.utc)
    with db_session_factory() as db:
        sys_row = AIRegistry(
            system_id="sys-rollup-1",
            workload_key="rollup-agent",
            name="RollupAgent",
            is_agent=True,
            risk_tier="limited",
            compliance_score=85,
            estimated_cost_savings_pct=20.0,
            current_model="gpt-4o",
        )
        db.add(sys_row)
        db.add_all(
            [
                AgentTelemetry(
                    span_id="sp-root",
                    trace_id="tr-rollup-1",
                    parent_span_id=None,
                    system_id="sys-rollup-1",
                    workload_key="rollup-agent",
                    agent_name="RollupAgent",
                    operation_name="invoke_agent",
                    input_tokens=2900,
                    output_tokens=480,
                    estimated_cost_usd=0.05,
                    behavior_anomaly_flag="none",
                    timestamp_start=now,
                    timestamp_end=now,
                ),
                AgentTelemetry(
                    span_id="sp-child",
                    trace_id="tr-rollup-1",
                    parent_span_id="sp-root",
                    system_id="sys-rollup-1",
                    workload_key="rollup-agent",
                    agent_name="RollupAgent",
                    operation_name="chat",
                    input_tokens=2900,
                    output_tokens=480,
                    estimated_cost_usd=0.05,
                    behavior_anomaly_flag="high_latency",
                    timestamp_start=now,
                    timestamp_end=now,
                ),
            ]
        )
        db.commit()

    cfg = Settings(database_url="sqlite:///:memory:", gemini_api_key="")
    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    executed_sql: List[str] = []
    engine = db_session_factory().bind

    def _capture_sql(conn, cursor, statement, parameters, context, executemany):
        executed_sql.append(statement.lower())

    event.listen(engine, "before_cursor_execute", _capture_sql)
    try:
        ov = client.get("/api/overview")
        met = client.get("/api/telemetry/metrics")
    finally:
        event.remove(engine, "before_cursor_execute", _capture_sql)

    assert ov.status_code == 200
    assert met.status_code == 200
    ov_data = ov.json()
    met_data = met.json()

    assert ov_data["kpis"]["total_spans"] == 2
    assert ov_data["kpis"]["total_anomalies"] == 1
    assert ov_data["kpis"]["total_tokens"] == 3380
    assert ov_data["kpis"]["total_telemetry_cost_usd"] == 0.05
    assert met_data["agent_breakdown"][0]["input_tokens"] == 2900
    assert met_data["agent_breakdown"][0]["output_tokens"] == 480
    assert met_data["agent_breakdown"][0]["cost_usd"] == 0.05
    assert any("group by agent_telemetry.trace_id" in sql for sql in executed_sql)


def test_vercel_cors_and_stream_413_and_eventbridge_put_targets(db_session_factory) -> None:
    cfg = Settings(
        database_url="sqlite:///:memory:",
        gemini_api_key="",
        truvanai_cors_origins="https://truvanai.vercel.app, https://preview.vercel.app/",
    )
    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    preflight = client.options(
        "/api/overview",
        headers={
            "Origin": "https://truvanai.vercel.app",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers.get("access-control-allow-origin") == "https://truvanai.vercel.app"

    oversized = client.post(
        "/api/events/aws-eventbridge",
        content=b"{" + b"x" * (262_144 + 10) + b"}",
        headers={"Content-Type": "application/json"},
    )
    assert oversized.status_code == 413

    class _FakeEventsClient:
        def __init__(self) -> None:
            self.put_rule_calls: List[Dict[str, Any]] = []
            self.put_targets_calls: List[Dict[str, Any]] = []

        def put_rule(self, **kwargs):
            self.put_rule_calls.append(kwargs)
            return {"RuleArn": "arn:aws:events:ap-southeast-2:000000000000:rule/truvanai-ai-governance-watch"}

        def put_targets(self, **kwargs):
            self.put_targets_calls.append(kwargs)
            return {"FailedEntryCount": 0, "FailedEntries": []}

    class _FakeEventsSession:
        def __init__(self) -> None:
            self.events_client = _FakeEventsClient()

        def client(self, service_name: str, region_name: str = ""):
            assert service_name == "events"
            return self.events_client

    sess_no_target = _FakeEventsSession()
    res_no_target = ensure_eventbridge_rule(settings=cfg, boto_session=sess_no_target)
    assert res_no_target["status"] == "enabled"
    assert res_no_target["target_configured"] is False
    assert len(sess_no_target.events_client.put_targets_calls) == 0

    sess_with_target = _FakeEventsSession()
    res_with_target = ensure_eventbridge_rule(
        settings=cfg,
        boto_session=sess_with_target,
        target_arn="arn:aws:sqs:ap-southeast-2:000000000000:truvanai-events",
    )
    assert res_with_target["status"] == "enabled"
    assert res_with_target["target_configured"] is True
    assert len(sess_with_target.events_client.put_targets_calls) == 1
