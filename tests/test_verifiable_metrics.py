"""Tests for TruvanAI Verifiable Metrics Architecture (Pillars A, B, C & External Pricing Catalog)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import event

from backend.agents.classifier import (
    _validate_finops_recommendation,
    build_iso42001_controls_matrix,
)
from backend.api.main import create_app
from backend.config import Settings
from backend.db.models import AIRegistry, AgentTelemetry
from backend.telemetry.pricing import (
    clear_pricing_catalog_cache,
    compute_model_savings_pct,
    estimate_cost_detailed,
    estimate_span_cost,
    format_pricing_rubric_lines,
    load_pricing_catalog,
    lookup_model_pricing,
)


def test_external_pricing_catalog_and_override(tmp_path: Path, monkeypatch) -> None:
    """Pricing catalog loads from JSON and supports TRUVANAI_PRICING_CATALOG_PATH override."""
    clear_pricing_catalog_cache()
    default_cat = load_pricing_catalog()
    assert default_cat["catalog_version"] == "2026-11-28"
    assert len(default_cat["models"]) == 22

    # Rubric lines dynamically include featured models
    rubric = format_pricing_rubric_lines()
    assert "claude-3-opus" in rubric
    assert "gemini-3.5-flash-lite" in rubric

    # Override catalog via env var
    custom_file = tmp_path / "custom_pricing.json"
    custom_file.write_text(
        json.dumps(
            {
                "catalog_version": "2026-12-01-custom",
                "effective_date": "2026-12-01",
                "currency": "USD",
                "unit": "per_1m_tokens",
                "models": {
                    "custom-llm-pro": {
                        "input_per_1m": 10.0,
                        "output_per_1m": 20.0,
                        "zero_cost": False,
                        "source": "Custom Enterprise Contract",
                        "rubric_featured": True,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("TRUVANAI_PRICING_CATALOG_PATH", str(custom_file))
    clear_pricing_catalog_cache()
    try:
        res = estimate_cost_detailed("custom-llm-pro", 1_000_000, 500_000)
        assert res.pricing_status == "exact"
        assert res.catalog_version == "2026-12-01-custom"
        assert res.cost_usd == 20.0
    finally:
        monkeypatch.delenv("TRUVANAI_PRICING_CATALOG_PATH", raising=False)
        clear_pricing_catalog_cache()


def test_unpriced_model_returns_zero_and_unpriced_status() -> None:
    """Unknown models must NEVER receive a silent fallback rate; they return $0.0 + unpriced."""
    res = estimate_cost_detailed("mystery-shadow-model-v9", 500_000, 250_000)
    assert res.cost_usd == 0.0
    assert res.pricing_status == "unpriced"
    assert res.matched_key is None
    assert res.input_rate_per_1m is None
    assert res.output_rate_per_1m is None
    assert estimate_span_cost("mystery-shadow-model-v9", 500_000, 250_000) == 0.0

    # Non-token zero-cost models are explicitly classified as non_token_zero
    heur = estimate_cost_detailed("heuristic", 10_000, 5_000)
    assert heur.cost_usd == 0.0
    assert heur.pricing_status == "non_token_zero"

    # Prefix match resolves longest key first
    pref = lookup_model_pricing("anthropic.claude-3-5-sonnet-20241022-v2:0")
    assert pref.pricing_status == "prefix_match"
    assert pref.matched_key == "claude-3-5-sonnet"


def test_annex_a10_fails_or_partial_when_model_card_is_none() -> None:
    """Wild shadow workloads with model_card=None must NOT falsely pass Annex A.10."""
    manifest_no_vendor = {"owner_email": "", "vendor_name": ""}
    matrix_fail = build_iso42001_controls_matrix(
        manifest_no_vendor, {"has_write_iam_scope": False}, model_card=None
    )
    assert matrix_fail["A.10"]["status"] == "fail"

    manifest_with_vendor = {"owner_email": "ops@example.com", "vendor_name": "Anthropic"}
    matrix_partial = build_iso42001_controls_matrix(
        manifest_with_vendor, {"has_write_iam_scope": False}, model_card=None
    )
    assert matrix_partial["A.10"]["status"] == "partial"

    matrix_pass = build_iso42001_controls_matrix(
        manifest_with_vendor, {"has_write_iam_scope": False}, model_card={"model": "claude-3-5-sonnet"}
    )
    assert matrix_pass["A.10"]["status"] == "pass"


def test_deterministic_finops_savings_pct_calculation() -> None:
    """Savings % is always deterministically computed from catalog rates + observed telemetry."""
    # Opus (15/75) -> gemini-3.5-flash-lite (0.075/0.30) with default 75/25 blend
    pct, priced = compute_model_savings_pct("claude-3-opus", "gemini-3.5-flash-lite")
    assert priced is True
    assert pct > 98.0

    # Unpriced current model -> 0.0%
    pct_unpriced, priced_u = compute_model_savings_pct("unknown-custom-llm", "gemini-3.5-flash-lite")
    assert priced_u is False
    assert pct_unpriced == 0.0

    # _validate_finops_recommendation overwrites hallucinated LLM savings % with exact catalog math
    result = {
        "ai_type": "autonomous_agent",
        "recommended_model": "gemini-3.5-flash-lite",
        "estimated_cost_savings_pct": 42.0,  # hallucinated LLM number
        "task_complexity_tier": "moderate",
        "recommendation_rationale": "Switch to lite.",
    }
    _validate_finops_recommendation(
        {"current_model": "gpt-4o"},
        result,
        observed_telemetry={"avg_input_tokens": 1000, "avg_output_tokens": 1000},
    )
    expected_pct, _ = compute_model_savings_pct(
        "gpt-4o",
        "gemini-3.5-flash-lite",
        observed_telemetry={"avg_input_tokens": 1000, "avg_output_tokens": 1000},
    )
    assert result["estimated_cost_savings_pct"] == expected_pct
    assert result["estimated_cost_savings_pct"] != 42.0


def test_verifiable_metrics_endpoints_and_single_telemetry_scan(db_session_factory) -> None:
    """Overview, telemetry/metrics, and recommendations expose Pillars A, B, C without synthetic projections."""
    now = datetime.now(timezone.utc)
    with db_session_factory() as db:
        # 1. Active discovered manifest system (observed telemetry)
        sys_a = AIRegistry(
            system_id="sys-active-1",
            workload_key="refund-agent",
            name="RefundAgent",
            business_unit="Finance",
            owner_email="fin@corp.io",
            lifecycle_status="prod",
            discovery_source="s3_manifest",
            is_agent=True,
            risk_tier="high",
            impact_assessment_status="approved",
            human_oversight_mechanism="Manager approval",
            guardrails_configured=["pii-redaction"],
            monitoring_enabled=True,
            compliance_score=90,
            compliance_gaps=[
                {"clause": "A.6.2", "severity": "high", "gap": "Minor drift", "remediation": "Sync SSM"}
            ],
            iso42001_controls_matrix={
                "A.3": {"name": "Owner", "status": "pass", "evidence": "ok"},
                "A.5": {"name": "AIIA", "status": "pass", "evidence": "ok"},
                "A.10": {"name": "Card", "status": "partial", "evidence": "missing card"},
            },
            current_model="gpt-4o",
            recommended_model="gemini-3.5-flash-lite",
            estimated_cost_savings_pct=90.0,
        )
        # 2. Wild shadow system (no telemetry yet, unpriced model)
        sys_b = AIRegistry(
            system_id="sys-wild-1",
            workload_key="shadow-bot",
            name="ShadowBot",
            business_unit="Marketing",
            owner_email="",
            lifecycle_status="prod",
            discovery_source="iam_ai_principal",
            is_agent=False,
            risk_tier="prohibited",
            impact_assessment_status="not_started",
            human_oversight_mechanism="",
            guardrails_configured=[],
            monitoring_enabled=False,
            compliance_score=10,
            compliance_gaps=[
                {"clause": "A.5", "severity": "critical", "gap": "No AIIA", "remediation": "Run AIIA"}
            ],
            iso42001_controls_matrix={
                "A.3": {"name": "Owner", "status": "fail", "evidence": "none"},
                "A.10": {"name": "Card", "status": "fail", "evidence": "none"},
            },
            current_model="mystery-shadow-llm",
            recommended_model="gemini-3.5-flash-lite",
            estimated_cost_savings_pct=0.0,
        )
        # 3. Self-dogfood crawler agent (excluded from active_discovered)
        sys_self = AIRegistry(
            system_id="sys-self-1",
            workload_key="truvanai-crawler-agent",
            name="TruvanAI-Crawler",
            business_unit="AI Governance Platform",
            owner_email="gov@truvanai.internal",
            lifecycle_status="prod",
            discovery_source="self_dogfood",
            is_agent=True,
            risk_tier="low",
            impact_assessment_status="approved",
            monitoring_enabled=True,
            compliance_score=100,
            compliance_gaps=[],
            iso42001_controls_matrix={"A.3": {"name": "Owner", "status": "pass", "evidence": "ok"}},
            current_model="gemini-3.5-flash-lite",
            recommended_model="gemini-3.5-flash-lite",
            estimated_cost_savings_pct=0.0,
        )
        db.add_all([sys_a, sys_b, sys_self])

        # Telemetry: 1 discovered trace + 2 crawler traces (cold + warm) + 1 observer trace
        db.add_all(
            [
                AgentTelemetry(
                    span_id="sp-disc-1",
                    trace_id="tr-disc-1",
                    parent_span_id=None,
                    system_id="sys-active-1",
                    workload_key="refund-agent",
                    agent_name="RefundAgent",
                    operation_name="invoke_agent",
                    request_model="gpt-4o",
                    response_model="gpt-4o",
                    input_tokens=2000,
                    output_tokens=500,
                    estimated_cost_usd=0.01,
                    duration_ms=450.0,
                    status_code="OK",
                    behavior_anomaly_flag="none",
                    timestamp_start=now,
                    timestamp_end=now,
                ),
                AgentTelemetry(
                    span_id="sp-crawl-cold",
                    trace_id="tr-crawl-cold",
                    parent_span_id=None,
                    system_id="sys-self-1",
                    workload_key="truvanai-crawler-agent",
                    agent_name="TruvanAI-Crawler",
                    operation_name="invoke_agent",
                    request_model="gemini-3.5-flash-lite",
                    response_model="gemini-3.5-flash-lite",
                    input_tokens=1000,
                    output_tokens=200,
                    estimated_cost_usd=0.000135,
                    duration_ms=4000.0,
                    status_code="OK",
                    behavior_anomaly_flag="none",
                    timestamp_start=now.replace(minute=max(0, now.minute - 2)),
                    timestamp_end=now.replace(minute=max(0, now.minute - 2)),
                    attributes_json={
                        "truvanai.crawl_duration_ms": 4000.0,
                        "truvanai.discovered_count": 2,
                        "truvanai.cached_count": 0,
                        "truvanai.reclassified_count": 2,
                        "truvanai.s3_etag_skipped_count": 0,
                        "truvanai.s3_manifests_total": 1,
                        "truvanai.gemini_calls_made": 1,
                    },
                ),
                AgentTelemetry(
                    span_id="sp-crawl-warm",
                    trace_id="tr-crawl-warm",
                    parent_span_id=None,
                    system_id="sys-self-1",
                    workload_key="truvanai-crawler-agent",
                    agent_name="TruvanAI-Crawler",
                    operation_name="invoke_agent",
                    request_model="gemini-3.5-flash-lite",
                    response_model="gemini-3.5-flash-lite",
                    input_tokens=0,
                    output_tokens=0,
                    estimated_cost_usd=0.0,
                    duration_ms=1000.0,
                    status_code="OK",
                    behavior_anomaly_flag="none",
                    timestamp_start=now,
                    timestamp_end=now,
                    attributes_json={
                        "truvanai.crawl_duration_ms": 1000.0,
                        "truvanai.discovered_count": 2,
                        "truvanai.cached_count": 2,
                        "truvanai.reclassified_count": 0,
                        "truvanai.s3_etag_skipped_count": 1,
                        "truvanai.s3_manifests_total": 1,
                        "truvanai.gemini_calls_made": 0,
                    },
                ),
                AgentTelemetry(
                    span_id="sp-obs-1",
                    trace_id="tr-obs-1",
                    parent_span_id=None,
                    system_id=None,
                    workload_key="truvanai-observer-agent",
                    agent_name="TruvanAI-Observer",
                    operation_name="invoke_agent",
                    duration_ms=320.0,
                    status_code="OK",
                    behavior_anomaly_flag="none",
                    timestamp_start=now,
                    timestamp_end=now,
                    attributes_json={
                        "truvanai.spans_ingested": 1,
                        "truvanai.anomalies_detected": 0,
                        "truvanai.skipped_s3_objects": 3,
                        "truvanai.traces_processed": 1,
                    },
                ),
            ]
        )
        db.commit()

    cfg = Settings(database_url="sqlite:///:memory:", gemini_api_key="")
    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    # Verify single full scan constraint on /api/overview
    executed_sql: list[str] = []
    engine = db_session_factory.kw["bind"]

    def _capture(_conn, _cursor, statement, *_args):
        executed_sql.append(statement)

    event.listen(engine, "before_cursor_execute", _capture)
    try:
        ov_resp = client.get("/api/overview")
    finally:
        event.remove(engine, "before_cursor_execute", _capture)

    assert ov_resp.status_code == 200
    full_scans = [q for q in executed_sql if "FROM agent_telemetry" in q and "LIMIT" not in q.upper()]
    assert len(full_scans) <= 1

    ov = ov_resp.json()
    assert "projected_monthly_savings_usd" not in ov["kpis"]
    assert ov["scope"]["active_discovered_count"] == 2
    assert ov["scope"]["excluded_counts"]["self_dogfood"] == 1

    # Pillar A assertions
    gov = ov["governance_metrics"]
    assert gov["annex_a_evidence_coverage"]["passing"] == 2
    assert gov["annex_a_evidence_coverage"]["partial"] == 1
    assert gov["annex_a_evidence_coverage"]["failing"] == 2
    assert gov["annex_a_evidence_coverage"]["total"] == 5
    assert gov["discovery_channel_coverage"]["manifest_registered"] == 1
    assert gov["discovery_channel_coverage"]["wild_discovered"] == 1
    assert gov["governance_readiness_counts"]["assigned_owner"]["met"] == 1
    assert gov["governance_readiness_counts"]["assigned_owner"]["total"] == 2
    assert gov["findings_by_severity"]["critical"] == 1
    assert gov["findings_by_severity"]["high"] == 1
    assert gov["findings_by_severity"]["systems_with_critical_findings"] == 1

    # Pillar B assertions
    perf = ov["audit_performance"]
    assert perf["crawl_performance"]["latest_crawl_duration_ms"] == 1000.0
    assert perf["crawl_performance"]["latest_run_type"] == "warm"
    assert perf["crawl_performance"]["warm_vs_cold_speedup_pct"] == 75.0
    assert perf["crawl_efficiency"]["cache_hit_rate_pct"] == 100.0
    assert perf["crawl_efficiency"]["s3_etag_skip_rate_pct"] == 100.0
    assert perf["observer_performance"]["s3_watermark_skip_rate_pct"] == 75.0
    assert perf["runtime_observability_slos"]["discovered"]["trace_count"] == 1
    assert perf["runtime_observability_slos"]["self_dogfood"]["trace_count"] == 3

    # Pillar C assertions
    fin = ov["finops"]
    assert fin["observed_total_cost_usd"] == 0.01
    assert fin["platform_self_dogfood_cost_usd"] == 0.000135
    assert fin["observed_savings_on_recorded_spend_usd"] == 0.009
    assert fin["spend_weighted_savings_pct"] == 90.0
    assert fin["pricing_coverage_pct"] == 100.0
    assert fin["pricing_catalog_version"] == "2026-11-28"

    # /api/telemetry/metrics includes audit_performance and pricing_coverage
    met_resp = client.get("/api/telemetry/metrics")
    assert met_resp.status_code == 200
    met = met_resp.json()
    assert "audit_performance" in met
    assert met["pricing_coverage"]["pricing_catalog_version"] == "2026-11-28"

    # /api/recommendations includes finops & per-system unit economics
    rec_resp = client.get("/api/recommendations")
    assert rec_resp.status_code == 200
    rec = rec_resp.json()
    assert rec["finops"]["observed_total_cost_usd"] == 0.01
    items_by_wkey = {item["workload_key"]: item for item in rec["items"]}
    assert items_by_wkey["refund-agent"]["observed_trace_count"] == 1
    assert items_by_wkey["refund-agent"]["observed_cost_per_1k_invocations_usd"] == 10.0
    assert items_by_wkey["refund-agent"]["observed_savings_per_1k_invocations_usd"] == 9.0
    assert items_by_wkey["shadow-bot"]["observed_trace_count"] == 0
    assert items_by_wkey["shadow-bot"]["observed_cost_per_1k_invocations_usd"] is None
    assert items_by_wkey["shadow-bot"]["current_model_pricing_status"] == "unpriced"
