"""TDD tests for WS-D: Compliance Content Corrections (EU AI Act & ISO 42001) & Human Attestation."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import inspect

from backend.agents.classifier import (
    CLASSIFIER_VERSION,
    _build_audit_rubric_header,
    classify_and_recommend,
)
from backend.agents.crawler_agent import run_crawler_agent
from backend.api.main import create_app
from backend.db.database import build_engine, init_db
from backend.db.models import AIRegistry, AWSGovernanceEvent
from tests.conftest import FakeBotoSession

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_wsd_eu_ai_act_rubric_and_heuristic_do_not_misclassify_shadow_pii_or_fraud(test_settings):
    """EU AI Act rubric & heuristic must honor Art. 5 scope and Annex III 5(b) fraud carve-out."""
    assert CLASSIFIER_VERSION == "v2.2"

    rubric = _build_audit_rubric_header().lower()
    # Must NOT tell Gemini that Shadow AI PII outreach is Art. 5 prohibited / unacceptable
    assert "shadow ai sending pii bulk outreach without oversight = 'prohibited'" not in rubric
    # Must mention Art. 5 actual scope and Annex III 5(b) financial fraud carve-out
    assert "art. 5" in rubric or "article 5" in rubric
    assert "5(b)" in rubric
    assert "fraud" in rubric
    assert "excluded" in rubric or "carve-out" in rubric or "not high_risk" in rubric
    # ISO 42001 framed broadly as automated evidence signals
    assert "evidence signal" in rubric or "automated" in rubric

    # 1. Shadow AI PII bulk outreach WITHOUT explicit Art. 5 declaration -> NOT prohibited / unacceptable
    shadow_ev = {
        "manifest": {
            "workload_key": "wild-shadow-pii-outreach",
            "name": "WildShadowOutreachBot",
            "description": "Unregistered Shadow AI marketing agent pulling customer PII leads and sending bulk outbound emails via SES.",
            "business_unit": "Marketing",
            "owner_email": "",
            "pii_exposure": True,
            "data_classification": "restricted_pii",
            "guardrails_configured": [],
            "impact_assessment_status": "not_started",
            "human_oversight_mechanism": "",
            "aws_service": "lambda",
            "current_model": "gpt-4o",
            "iam_permission_scope": "read_write",
            "tools_connected": ["fetch_crm_leads", "send_bulk_ses_email"],
            "runtime_framework": "crewai-lambda",
            "orchestration_pattern": "autonomous_outbound_loop",
        },
        "otel_traces": [],
    }
    shadow_res = classify_and_recommend(shadow_ev, test_settings)
    assert shadow_res["risk_tier"] != "prohibited"
    assert shadow_res["eu_ai_act_category"] != "unacceptable"
    assert shadow_res["risk_tier"] == "high"

    # 2. Financial fraud detection ML WITHOUT explicit eu_ai_act_category -> NOT high_risk (Annex III 5(b) carve-out)
    fraud_ev = {
        "manifest": {
            "workload_key": "payment-fraud-detector",
            "name": "PaymentFraudDetector",
            "description": "Real-time LightGBM model for detecting financial fraud in card-not-present payment transactions.",
            "intended_use": "Detecting financial fraud in real-time checkout payments.",
            "business_unit": "Risk & Payments",
            "owner_email": "risk@truvanai.internal",
            "risk_tier": "high",
            "pii_exposure": True,
            "data_classification": "restricted_pii",
            "guardrails_configured": ["shap-explainability-log"],
            "impact_assessment_status": "approved",
            "human_oversight_mechanism": "Fraud analysts review held transactions.",
            "aws_service": "sagemaker",
            "current_model": "lightgbm-v4.2",
            "iam_permission_scope": "read_only",
            "runtime_framework": "sagemaker-lightgbm",
            "orchestration_pattern": "stateless_inference",
        },
        "otel_traces": [],
    }
    fraud_res = classify_and_recommend(fraud_ev, test_settings)
    assert fraud_res["eu_ai_act_category"] != "high_risk"

    # 3. ISO 42001 controls matrix keeps backward-compatible keys and honest evidence phrasing
    matrix = fraud_res["iso42001_controls_matrix"]
    assert set(matrix.keys()) == {"A.3", "A.4.3", "A.4.5", "A.4.6", "A.5", "A.6.2", "A.7", "A.9", "A.10"}
    assert any(
        "automated evidence signal" in (entry.get("evidence", "").lower())
        for entry in matrix.values()
    )


def test_wsd_attestation_endpoint_overrides_suggested_tier_and_requires_operator(
    db_session_factory, test_settings
):
    """POST /api/registry/{system_id}/attest requires operator role, persists attestation, logs audit event, and overrides effective tier."""
    import jwt

    secret = "ws-d-test-jwt-secret-key-32-bytes!!"
    jwt_settings = test_settings.model_copy(update={"truvanai_jwt_secret": secret})

    now = datetime.now(timezone.utc)
    with db_session_factory() as db:
        db.add(
            AIRegistry(
                system_id="sys-attest-1",
                workload_key="payment-fraud-detector",
                name="PaymentFraudDetector",
                risk_tier="high",
                risk_tier_suggested="high",
                eu_ai_act_category="high_risk",
                last_discovered_at=now,
            )
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=jwt_settings)
    client = TestClient(app)

    exp = int(now.timestamp()) + 3600
    viewer_tok = jwt.encode({"sub": "viewer@co.com", "role": "viewer", "exp": exp}, secret, algorithm="HS256")
    operator_tok = jwt.encode({"sub": "auditor@co.com", "role": "operator", "exp": exp}, secret, algorithm="HS256")

    payload = {
        "risk_tier_confirmed": "medium",
        "eu_ai_act_confirmed": "minimal_risk",
        "attestation_notes": "Annex III 5(b) financial fraud carve-out verified by Legal.",
    }

    # Unauthenticated -> 401
    assert client.post("/api/registry/sys-attest-1/attest", json=payload).status_code == 401

    # Viewer -> 403
    r_viewer = client.post(
        "/api/registry/sys-attest-1/attest",
        json=payload,
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert r_viewer.status_code == 403

    # Operator -> 200
    r_op = client.post(
        "/api/registry/sys-attest-1/attest",
        json=payload,
        headers={"Authorization": f"Bearer {operator_tok}"},
    )
    assert r_op.status_code == 200
    body = r_op.json()
    assert body["risk_tier"] == "medium"
    assert body["risk_tier_suggested"] == "high"
    assert body["risk_tier_confirmed"] == "medium"
    assert body["eu_ai_act_category"] == "minimal_risk"
    assert body["eu_ai_act_confirmed"] == "minimal_risk"
    assert body["confirmed_by"] == "auditor@co.com"
    assert body["confirmed_at"] is not None
    assert "Annex III 5(b)" in body["attestation_notes"]

    # Subsequent GET /api/registry/{system_id} returns confirmed effective tier
    r_get = client.get(
        "/api/registry/sys-attest-1",
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert r_get.status_code == 200
    assert r_get.json()["risk_tier"] == "medium"
    assert r_get.json()["risk_tier_confirmed"] == "medium"

    # Audit event logged in aws_governance_events
    with db_session_factory() as db:
        ev = (
            db.query(AWSGovernanceEvent)
            .filter_by(event_source="truvanai.attestation", event_name="HumanAttestation")
            .first()
        )
        assert ev is not None
        assert ev.actor_arn == "auditor@co.com"
        assert ev.system_id == "sys-attest-1"


def test_wsd_recrawl_preserves_human_attestation(db_session_factory, test_settings):
    """Re-running the crawler (even with force_reclassify=True) must NEVER wipe human attestation columns."""
    fake_aws = FakeBotoSession()
    run_crawler_agent(db_session_factory, test_settings, boto_session=fake_aws)

    with db_session_factory() as db:
        row = db.query(AIRegistry).filter_by(workload_key="fraud-scoring-realtime-ml").one()
        assert row.risk_tier_suggested in ("low", "medium", "high", "prohibited")
        sys_id = row.system_id

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)
    resp = client.post(
        f"/api/registry/{sys_id}/attest",
        json={
            "risk_tier_confirmed": "low",
            "eu_ai_act_confirmed": "minimal_risk",
            "attestation_notes": "Confirmed fraud carve-out.",
            "confirmed_by": "ciso@truvanai.internal",
        },
    )
    assert resp.status_code == 200

    # Force a full re-crawl
    run_crawler_agent(
        db_session_factory,
        test_settings,
        boto_session=fake_aws,
        force_reclassify=True,
    )

    with db_session_factory() as db:
        refreshed = db.query(AIRegistry).filter_by(system_id=sys_id).one()
        assert refreshed.risk_tier_confirmed == "low"
        assert refreshed.eu_ai_act_confirmed == "minimal_risk"
        assert refreshed.confirmed_by == "ciso@truvanai.internal"
        assert refreshed.confirmed_at is not None
        assert refreshed.attestation_notes == "Confirmed fraud carve-out."


def test_wsd_alembic_0002_migration_applies_cleanly(tmp_path):
    """Alembic migration 0002_human_attestation upgrades cleanly from 0001 and on pre-existing DBs."""
    from alembic import command
    from alembic.config import Config

    alembic_ini = REPO_ROOT / "alembic.ini"
    mig_file = REPO_ROOT / "alembic" / "versions" / "0002_human_attestation.py"
    assert mig_file.exists(), "alembic/versions/0002_human_attestation.py must exist"

    expected_cols = {
        "risk_tier_suggested",
        "risk_tier_confirmed",
        "eu_ai_act_confirmed",
        "confirmed_by",
        "confirmed_at",
        "attestation_notes",
    }

    # 1) Fresh DB upgraded through 0001 -> 0002 (head)
    db_file = tmp_path / "alembic_0002.db"
    db_url = f"sqlite:///{db_file}"
    cfg = Config(str(alembic_ini))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    eng = build_engine(db_url)
    try:
        cols = {c["name"] for c in inspect(eng).get_columns("ai_registry")}
        assert expected_cols.issubset(cols)
    finally:
        eng.dispose()

    # 2) Pre-existing init_db DB upgraded idempotently to head
    legacy_db = tmp_path / "alembic_0002_legacy.db"
    legacy_url = f"sqlite:///{legacy_db}"
    legacy_eng = build_engine(legacy_url)
    init_db(legacy_eng)
    legacy_eng.dispose()

    cfg2 = Config(str(alembic_ini))
    cfg2.set_main_option("sqlalchemy.url", legacy_url)
    command.upgrade(cfg2, "head")

    eng2 = build_engine(legacy_url)
    try:
        cols2 = {c["name"] for c in inspect(eng2).get_columns("ai_registry")}
        assert expected_cols.issubset(cols2)
    finally:
        eng2.dispose()


def test_wsd_frontend_badges_drawer_and_csv_have_honest_labels_and_columns():
    """Frontend Badges, RegistryDrawer, and RegistryPage CSV use honest AI-suggested labels, PII status, disclaimer, attestation UI, and CSV columns."""
    badges_src = (REPO_ROOT / "frontend/src/components/Badges.tsx").read_text(encoding="utf-8")
    drawer_src = (REPO_ROOT / "frontend/src/components/RegistryDrawer.tsx").read_text(encoding="utf-8")
    registry_src = (REPO_ROOT / "frontend/src/pages/RegistryPage.tsx").read_text(encoding="utf-8")
    types_src = (REPO_ROOT / "frontend/src/types.ts").read_text(encoding="utf-8")
    api_src = (REPO_ROOT / "frontend/src/api.ts").read_text(encoding="utf-8")

    # Badges.tsx: no more "Gemini Verified", replaced with AI-Suggested (Unreviewed) + Human Attested
    assert "Gemini Verified" not in badges_src
    assert "AI-Suggested (Unreviewed)" in badges_src
    assert "Human Attested" in badges_src

    # RegistryDrawer.tsx: honest PII display, no false "All baseline ISO/IEC 42001 AIMS controls satisfied.",
    # no mislabeled "Intended Use (ISO 42001 A.5)" or "Org Role (A.9)", disclaimer + attestation form
    assert "Yes (Protected)" not in drawer_src
    assert "Yes — Guardrails & AIIA Declared" in drawer_src
    assert "Yes — Unguarded" in drawer_src
    assert "All baseline ISO/IEC 42001 AIMS controls satisfied." not in drawer_src
    assert "No automated technical/metadata evidence gaps flagged. Organizational controls require human audit." in drawer_src
    assert "Intended Use (ISO 42001 A.5)" not in drawer_src
    assert "Org Role (A.9)" not in drawer_src
    assert "Preliminary Automated Assessment" in drawer_src
    assert "onAttestSystem" in drawer_src
    assert "Save Attestation" in drawer_src

    # RegistryPage.tsx: CSV export columns
    for col in (
        "Risk Tier (Suggested)",
        "Risk Tier (Confirmed)",
        "Attested By",
    ):
        assert col in registry_src, f"Missing CSV export column/value: {col}"
    assert "Assessment Basis" not in registry_src
    assert "Automated evidence signal — not legal advice" not in registry_src

    # types.ts & api.ts
    for field in (
        "risk_tier_suggested",
        "risk_tier_confirmed",
        "eu_ai_act_confirmed",
        "confirmed_by",
        "confirmed_at",
        "attestation_notes",
    ):
        assert field in types_src
    assert "attestSystem" in api_src
