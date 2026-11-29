"""WS-F Telemetry Accuracy & Scope Consistency TDD tests (P1-4, P1-5)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from backend.agents.classifier import compute_evidence_hash
from backend.agents.crawler_agent import _compute_s3_warm_hash, _load_telemetry_stats_by_workload
from backend.api.main import create_app
from backend.db.models import AIRegistry, AgentTelemetry
from backend.telemetry.pricing import clear_pricing_catalog_cache


def test_wsf_ttft_estimated_surfaced_in_traces_api(db_session_factory, test_settings) -> None:
    """Estimated vs measured TTFT provenance is surfaced on /api/telemetry/traces and /api/registry/{id}."""
    now = datetime.now(timezone.utc)
    with db_session_factory() as db:
        sys_row = AIRegistry(
            system_id="sys-ttft-1",
            workload_key="ttft-agent",
            name="TTFTAgent",
            business_unit="Engineering",
            owner_email="eng@example.com",
            lifecycle_status="prod",
            discovery_source="s3_manifest",
            is_agent=True,
            current_model="gpt-4o",
            recommended_model="gemini-3.5-flash-lite",
        )
        db.add(sys_row)
        db.add_all(
            [
                AgentTelemetry(
                    span_id="sp-ttft-measured",
                    trace_id="tr-ttft-1",
                    parent_span_id=None,
                    system_id="sys-ttft-1",
                    workload_key="ttft-agent",
                    agent_name="TTFTAgent",
                    operation_name="chat",
                    duration_ms=1000.0,
                    ttft_ms=180.0,
                    tokens_per_second=50.0,
                    input_tokens=100,
                    output_tokens=50,
                    estimated_cost_usd=0.001,
                    status_code="OK",
                    behavior_anomaly_flag="none",
                    timestamp_start=now,
                    timestamp_end=now,
                    attributes_json={"truvanai.ttft_estimated": False},
                ),
                AgentTelemetry(
                    span_id="sp-ttft-estimated",
                    trace_id="tr-ttft-1",
                    parent_span_id="sp-ttft-measured",
                    system_id="sys-ttft-1",
                    workload_key="ttft-agent",
                    agent_name="TTFTAgent",
                    operation_name="chat",
                    duration_ms=2000.0,
                    ttft_ms=500.0,
                    tokens_per_second=40.0,
                    input_tokens=100,
                    output_tokens=50,
                    estimated_cost_usd=0.001,
                    status_code="OK",
                    behavior_anomaly_flag="none",
                    timestamp_start=now + timedelta(milliseconds=10),
                    timestamp_end=now + timedelta(milliseconds=2010),
                    attributes_json={"truvanai.ttft_estimated": True},
                ),
            ]
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    traces_resp = client.get("/api/telemetry/traces")
    assert traces_resp.status_code == 200
    traces = traces_resp.json()
    assert len(traces) == 1
    spans_by_id = {sp["span_id"]: sp for sp in traces[0]["spans"]}
    assert "ttft_estimated" in spans_by_id["sp-ttft-measured"]
    assert spans_by_id["sp-ttft-measured"]["ttft_estimated"] is False
    assert spans_by_id["sp-ttft-estimated"]["ttft_estimated"] is True

    detail_resp = client.get("/api/registry/sys-ttft-1")
    assert detail_resp.status_code == 200
    detail_spans = {sp["span_id"]: sp for sp in detail_resp.json()["recent_telemetry"]}
    assert detail_spans["sp-ttft-measured"]["ttft_estimated"] is False
    assert detail_spans["sp-ttft-estimated"]["ttft_estimated"] is True


def test_wsf_crawler_p95_duration_is_real_percentile_not_max(db_session_factory) -> None:
    """_load_telemetry_stats_by_workload computes real p95 duration, not max()."""
    now = datetime.now(timezone.utc)
    durations = [100.0] * 19 + [10000.0]
    with db_session_factory() as db:
        for idx, dur in enumerate(durations):
            db.add(
                AgentTelemetry(
                    span_id=f"sp-p95-{idx}",
                    trace_id=f"tr-p95-{idx}",
                    parent_span_id=None,
                    workload_key="p95-workload",
                    agent_name="P95Agent",
                    operation_name="chat",
                    duration_ms=dur,
                    input_tokens=100,
                    output_tokens=50,
                    estimated_cost_usd=0.001,
                    status_code="OK",
                    behavior_anomaly_flag="none",
                    timestamp_start=now + timedelta(seconds=idx),
                    timestamp_end=now + timedelta(seconds=idx, milliseconds=int(dur)),
                )
            )
        db.commit()

        stats = _load_telemetry_stats_by_workload(db)

    assert "p95-workload" in stats
    p95 = stats["p95-workload"]["p95_duration_ms"]
    assert p95 < 10000.0, f"Expected true 95th percentile (<10000.0), got {p95}"
    assert 100.0 <= p95 <= 1000.0


def test_wsf_pricing_catalog_version_alters_evidence_and_warm_hash(
    tmp_path: Path, monkeypatch, test_settings
) -> None:
    """Changing the pricing catalog_version changes both compute_evidence_hash and _compute_s3_warm_hash."""
    cat_a = tmp_path / "pricing_a.json"
    cat_b = tmp_path / "pricing_b.json"
    base_payload = {
        "effective_date": "2026-11-28",
        "currency": "USD",
        "unit": "per_1m_tokens",
        "models": {
            "gpt-4o": {
                "input_per_1m": 2.5,
                "output_per_1m": 10.0,
                "zero_cost": False,
                "source": "Test",
                "rubric_featured": True,
            }
        },
    }
    cat_a.write_text(json.dumps({**base_payload, "catalog_version": "2026-11-28-v1"}), encoding="utf-8")
    cat_b.write_text(json.dumps({**base_payload, "catalog_version": "2026-12-01-v2"}), encoding="utf-8")

    evidence = {
        "discovery_source": "s3_manifest",
        "manifest": {"workload_key": "billing-agent", "current_model": "gpt-4o"},
    }
    indicators = {"agent_signal_score": 4}
    etag_pairs = [("workloads/billing-agent/manifest.json", "etag-123")]
    ssm_slot = {"ssm_config": {"current_model": "gpt-4o"}, "ssm_versions": {"/cfg": 1}}

    try:
        monkeypatch.setenv("TRUVANAI_PRICING_CATALOG_PATH", str(cat_a))
        clear_pricing_catalog_cache()
        ev_hash_a = compute_evidence_hash(evidence, indicators, test_settings)
        warm_hash_a = _compute_s3_warm_hash(etag_pairs, ssm_slot, None, test_settings)

        monkeypatch.setenv("TRUVANAI_PRICING_CATALOG_PATH", str(cat_b))
        clear_pricing_catalog_cache()
        ev_hash_b = compute_evidence_hash(evidence, indicators, test_settings)
        warm_hash_b = _compute_s3_warm_hash(etag_pairs, ssm_slot, None, test_settings)
    finally:
        monkeypatch.delenv("TRUVANAI_PRICING_CATALOG_PATH", raising=False)
        clear_pricing_catalog_cache()

    assert ev_hash_a != ev_hash_b
    assert warm_hash_a != warm_hash_b


def test_wsf_recommendations_excludes_self_dogfood_and_missing_in_aws(
    db_session_factory, test_settings
) -> None:
    """/api/recommendations filters items and totals to active_discovered (excluding self_dogfood & missing_in_aws)."""
    with db_session_factory() as db:
        db.add_all(
            [
                AIRegistry(
                    system_id="sys-rec-active-1",
                    workload_key="active-opt-agent",
                    name="ActiveOptAgent",
                    business_unit="Finance",
                    lifecycle_status="prod",
                    discovery_source="s3_manifest",
                    is_agent=True,
                    risk_tier="high",
                    current_model="gpt-4o",
                    recommended_model="gemini-3.5-flash-lite",
                    estimated_cost_savings_pct=90.0,
                ),
                AIRegistry(
                    system_id="sys-rec-active-2",
                    workload_key="active-keep-ml",
                    name="ActiveKeepML",
                    business_unit="Risk",
                    lifecycle_status="prod",
                    discovery_source="s3_manifest",
                    is_agent=False,
                    risk_tier="low",
                    current_model="xgboost",
                    recommended_model="xgboost",
                    estimated_cost_savings_pct=0.0,
                ),
                AIRegistry(
                    system_id="sys-rec-self",
                    workload_key="truvanai-crawler-agent",
                    name="TruvanAI-Crawler",
                    business_unit="AI Governance Platform",
                    lifecycle_status="prod",
                    discovery_source="self_dogfood",
                    is_agent=True,
                    risk_tier="low",
                    current_model="gemini-3.5-flash-lite",
                    recommended_model="gemini-3.5-flash-lite",
                    estimated_cost_savings_pct=0.0,
                ),
                AIRegistry(
                    system_id="sys-rec-missing",
                    workload_key="decommissioned-agent",
                    name="DecommissionedAgent",
                    business_unit="Legacy",
                    lifecycle_status="missing_in_aws",
                    discovery_source="s3_manifest",
                    is_agent=True,
                    risk_tier="medium",
                    current_model="claude-3-opus",
                    recommended_model="gemini-3.5-flash-lite",
                    estimated_cost_savings_pct=98.0,
                ),
            ]
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.get("/api/recommendations")
    assert resp.status_code == 200
    body = resp.json()
    wkeys = {item["workload_key"] for item in body["items"]}
    assert wkeys == {"active-opt-agent", "active-keep-ml"}
    assert body["total_systems"] == 2
    assert body["optimizable_systems"] == 1
    assert body["avg_savings_pct"] == 45.0


def test_wsf_telemetry_metrics_summary_counts_over_35_traces_accurately(
    db_session_factory, test_settings
) -> None:
    """/api/telemetry/metrics exposes server-side summary over all 35 traces even when /traces defaults to limit=30."""
    now = datetime.now(timezone.utc)
    with db_session_factory() as db:
        for i in range(35):
            # First 30 traces have measured TTFT = 200.0ms; last 5 have estimated TTFT = 800.0ms (excluded!)
            is_est = i >= 30
            db.add(
                AgentTelemetry(
                    span_id=f"sp-sum-{i:03d}",
                    trace_id=f"tr-sum-{i:03d}",
                    parent_span_id=None,
                    workload_key="summary-agent",
                    agent_name="SummaryAgent",
                    operation_name="chat",
                    duration_ms=1000.0,
                    ttft_ms=800.0 if is_est else 200.0,
                    tokens_per_second=100.0,
                    input_tokens=100,
                    output_tokens=50,
                    estimated_cost_usd=0.001,
                    guardrail_triggered=(i < 4),
                    status_code="OK",
                    behavior_anomaly_flag="tool_retry_loop" if i < 3 else "none",
                    timestamp_start=now - timedelta(minutes=i),
                    timestamp_end=now - timedelta(minutes=i) + timedelta(seconds=1),
                    attributes_json={"truvanai.ttft_estimated": is_est},
                )
            )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    # Default /api/telemetry/traces limit=30 returns only 30 traces
    traces_resp = client.get("/api/telemetry/traces")
    assert traces_resp.status_code == 200
    assert len(traces_resp.json()) == 30

    # /api/telemetry/metrics summary counts all 35 traces accurately and excludes estimated TTFTs
    metrics_resp = client.get("/api/telemetry/metrics")
    assert metrics_resp.status_code == 200
    metrics = metrics_resp.json()
    assert "summary" in metrics
    summary = metrics["summary"]
    assert summary["total_traces"] == 35
    assert summary["total_spans"] == 35
    assert summary["total_tokens"] == 35 * 150
    assert abs(summary["total_cost_usd"] - 0.035) < 1e-6
    assert summary["anomalies"] == 3
    assert summary["guardrails"] == 4
    assert summary["avg_measured_ttft_ms"] == 200.0
    assert summary["avg_tps"] == 100.0
