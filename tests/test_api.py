"""FastAPI REST endpoint tests."""

from __future__ import annotations

from fastapi.testclient import TestClient

from backend.agents.crawler_agent import run_crawler_agent
from backend.agents.observability_agent import run_observability_agent
from backend.api.main import create_app
from backend.telemetry.otel_exporter import create_tracer
from tests.conftest import FakeBotoSession


def test_api_endpoints_end_to_end(db_session_factory, test_settings):
    fake_aws = FakeBotoSession()
    ct, cp = create_tracer("truvanai-crawler", db_session_factory)
    run_crawler_agent(db_session_factory, test_settings, tracer=ct, boto_session=fake_aws)
    cp.shutdown()

    ot, op = create_tracer("truvanai-observer", db_session_factory)
    run_observability_agent(db_session_factory, test_settings, tracer=ot, boto_session=fake_aws)
    op.shutdown()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["database_connected"] is True

    overview = client.get("/api/overview")
    assert overview.status_code == 200
    ov_json = overview.json()
    kpis = ov_json["kpis"]
    assert kpis["total_systems"] == 12
    assert kpis["agents_count"] == 7
    assert kpis["non_agents_count"] == 5
    assert kpis["self_dogfood_count"] == 2
    assert kpis["missing_in_aws_count"] == 0
    assert kpis["total_anomalies"] >= 9
    assert kpis["config_drift_count"] == 2
    assert kpis["ssm_synced_count"] == 12
    assert kpis["cloudwatch_active_count"] == 12
    assert len(ov_json["aws_services"]) >= 3
    assert len(ov_json["eu_ai_act_breakdown"]) == 4

    agents_only = client.get("/api/registry?is_agent=true")
    assert agents_only.status_code == 200
    assert len(agents_only.json()) == 9

    drifted_only = client.get("/api/registry?config_drift=true")
    assert drifted_only.status_code == 200
    assert len(drifted_only.json()) == 2
    assert all(r["config_drift_detected"] is True for r in drifted_only.json())
    assert all("A.6.2" in r["iso42001_controls_matrix"] for r in drifted_only.json())

    first_id = agents_only.json()[0]["system_id"]
    detail = client.get(f"/api/registry/{first_id}")
    assert detail.status_code == 200
    assert detail.json()["system_id"] == first_id
    assert "iso42001_controls_matrix" in detail.json()

    all_traces = client.get("/api/telemetry/traces?limit=50")
    assert all_traces.status_code == 200
    devops_trace = next(
        t
        for t in all_traces.json()
        if t["trace_id"] == "44444444444444444444444444440001"
    )
    assert devops_trace["total_input_tokens"] == 2900
    assert devops_trace["total_output_tokens"] == 480

    traces = client.get("/api/telemetry/traces?anomaly_only=true")
    assert traces.status_code == 200
    assert len(traces.json()) >= 6
    assert any(
        sp["anomaly_summary"] for tr in traces.json() for sp in tr["spans"] if sp["behavior_anomaly_flag"] != "none"
    )

    metrics = client.get("/api/telemetry/metrics")
    assert metrics.status_code == 200
    assert len(metrics.json()["tool_frequency"]) >= 5

    recs = client.get("/api/recommendations")
    assert recs.status_code == 200
    assert recs.json()["total_systems"] == 12
    assert recs.json()["optimizable_systems"] >= 7
