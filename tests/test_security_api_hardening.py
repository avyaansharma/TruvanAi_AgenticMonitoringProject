"""Security & API hardening tests for Fix 5 (DoS/OOM, single-flight jobs, attestation, filtering, EventBridge)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging

import jwt
import pytest
from fastapi.testclient import TestClient

from backend.api.main import create_app
from backend.config import Settings
from backend.db.models import AIRegistry, AgentTelemetry, AWSGovernanceEvent, BackgroundJob

TEST_JWT_SECRET = "truvanai-fix5-security-test-secret-32-bytes"
TEST_EB_SECRET = "truvanai-fix5-eventbridge-secret"


def _make_jwt(
    role: str = "operator",
    sub: str = "real-jwt-user@example.com",
    secret: str = TEST_JWT_SECRET,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": sub,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=30)).timestamp()),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


@pytest.mark.parametrize("bad_window", [-1, 366, 999999999])
def test_telemetry_metrics_rejects_invalid_window_days(db_session_factory, test_settings, bad_window: int):
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.get(f"/api/telemetry/metrics?window_days={bad_window}")
    assert resp.status_code == 422


def test_telemetry_metrics_allows_zero_all_time_window(db_session_factory, test_settings):
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.get("/api/telemetry/metrics?window_days=0")
    assert resp.status_code == 200


def test_telemetry_metrics_ttft_excludes_estimated_on_sqlite(db_session_factory, test_settings):
    now = datetime.now(timezone.utc)
    with db_session_factory() as db:
        db.add_all(
            [
                AgentTelemetry(
                    span_id="span-measured-1",
                    trace_id="trace-ttft-1",
                    agent_name="agent-a",
                    operation_name="invoke_agent",
                    timestamp_start=now,
                    ttft_ms=100.0,
                    attributes_json={"truvanai.ttft_estimated": False},
                ),
                AgentTelemetry(
                    span_id="span-measured-2",
                    trace_id="trace-ttft-1",
                    agent_name="agent-a",
                    operation_name="invoke_agent",
                    timestamp_start=now,
                    ttft_ms=200.0,
                    attributes_json={},
                ),
                AgentTelemetry(
                    span_id="span-estimated-1",
                    trace_id="trace-ttft-1",
                    agent_name="agent-a",
                    operation_name="invoke_agent",
                    timestamp_start=now,
                    ttft_ms=9999.0,
                    attributes_json={"truvanai.ttft_estimated": True},
                ),
            ]
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)
    resp = client.get("/api/telemetry/metrics?window_days=7")
    assert resp.status_code == 200
    assert resp.json()["summary"]["avg_measured_ttft_ms"] == 150.0


def test_enqueue_job_single_flight_deduplication(db_session_factory, test_settings, monkeypatch):
    # Pre-seed an active queued crawl job so the first request deduplicates deterministically
    # without racing the background ThreadPoolExecutor.
    existing_job_id = "existing-crawl-job-123"
    with db_session_factory() as db:
        db.add(
            BackgroundJob(
                job_id=existing_job_id,
                job_type="crawl",
                status="queued",
                created_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.post("/api/actions/crawl?async=true")
    assert resp.status_code == 202
    body = resp.json()
    assert body["job_id"] == existing_job_id
    assert body["job_type"] == "crawl"
    assert body["status"] == "queued"
    assert body["deduplicated"] is True

    # Also verify sequential calls when no active job exists: mock run_crawler_agent to block
    # briefly or check that a running job deduplicates the second call.
    with db_session_factory() as db:
        job = db.query(BackgroundJob).filter(BackgroundJob.job_id == existing_job_id).first()
        job.status = "running"
        db.commit()

    resp2 = client.post("/api/actions/crawl?async=true")
    assert resp2.status_code == 202
    body2 = resp2.json()
    assert body2["job_id"] == existing_job_id
    assert body2["status"] == "running"
    assert body2["deduplicated"] is True


def test_jwt_attestation_non_repudiation_ignores_spoofed_confirmed_by(db_session_factory):
    prod_cfg = Settings(
        database_url="sqlite:///:memory:",
        aws_default_region="ap-southeast-2",
        truvanai_env="production",
        truvanai_jwt_secret=TEST_JWT_SECRET,
        truvanai_eventbridge_secret=TEST_EB_SECRET,
    )
    with db_session_factory() as db:
        db.add(
            AIRegistry(
                system_id="sys-attest-1",
                workload_key="wk-attest-1",
                name="Attest Test Agent",
                is_agent=True,
                risk_tier="medium",
                eu_ai_act_category="limited_risk",
                discovery_source="aws_crawler",
                lifecycle_status="active",
            )
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=prod_cfg)
    client = TestClient(app)

    token = _make_jwt(role="operator", sub="authentic-operator@corp.local")
    resp = client.post(
        "/api/registry/sys-attest-1/attest",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "risk_tier_confirmed": "high",
            "eu_ai_act_confirmed": "high_risk",
            "confirmed_by": "spoofed-admin@evil.local",
            "attestation_notes": "Verified high-risk classification",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["confirmed_by"] == "authentic-operator@corp.local"
    assert data["risk_tier_confirmed"] == "high"
    assert data["eu_ai_act_confirmed"] == "high_risk"

    with db_session_factory() as db:
        evt = (
            db.query(AWSGovernanceEvent)
            .filter(AWSGovernanceEvent.system_id == "sys-attest-1")
            .first()
        )
        assert evt is not None
        assert evt.actor_arn == "authentic-operator@corp.local"
        assert evt.raw_detail_json["confirmed_by"] == "authentic-operator@corp.local"


def test_attested_risk_tier_filtering_and_recommendations(db_session_factory, test_settings):
    with db_session_factory() as db:
        db.add_all(
            [
                AIRegistry(
                    system_id="sys-attested-high",
                    workload_key="wk-attested-high",
                    name="Attested High Agent",
                    is_agent=True,
                    risk_tier="low",
                    risk_tier_confirmed="high",
                    eu_ai_act_category="minimal_risk",
                    eu_ai_act_confirmed="high_risk",
                    current_model="anthropic.claude-3-5-sonnet-20241022-v2:0",
                    recommended_model="anthropic.claude-3-5-haiku-20241022-v1:0",
                    estimated_cost_savings_pct=40.0,
                    discovery_source="aws_crawler",
                    lifecycle_status="active",
                ),
                AIRegistry(
                    system_id="sys-unattested-low",
                    workload_key="wk-unattested-low",
                    name="Unattested Low Agent",
                    is_agent=True,
                    risk_tier="low",
                    risk_tier_confirmed=None,
                    eu_ai_act_category="minimal_risk",
                    eu_ai_act_confirmed=None,
                    current_model="anthropic.claude-3-5-haiku-20241022-v1:0",
                    recommended_model="anthropic.claude-3-5-haiku-20241022-v1:0",
                    estimated_cost_savings_pct=0.0,
                    discovery_source="aws_crawler",
                    lifecycle_status="active",
                ),
            ]
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    high_resp = client.get("/api/registry?risk_tier=high")
    assert high_resp.status_code == 200
    high_ids = [item["system_id"] for item in high_resp.json()]
    assert high_ids == ["sys-attested-high"]

    # Should NOT match old unconfirmed risk_tier="low" once attested as "high"
    low_resp = client.get("/api/registry?risk_tier=low")
    assert low_resp.status_code == 200
    low_ids = [item["system_id"] for item in low_resp.json()]
    assert low_ids == ["sys-unattested-low"]

    # Should also filter by attested eu_ai_act_confirmed
    eu_resp = client.get("/api/registry?eu_ai_act_category=high_risk")
    assert eu_resp.status_code == 200
    assert [item["system_id"] for item in eu_resp.json()] == ["sys-attested-high"]

    recs_resp = client.get("/api/recommendations")
    assert recs_resp.status_code == 200
    items_by_id = {item["system_id"]: item for item in recs_resp.json()["items"]}
    assert items_by_id["sys-attested-high"]["risk_tier"] == "high"
    assert items_by_id["sys-unattested-low"]["risk_tier"] == "low"


def test_eventbridge_invalid_payload_returns_generic_422(db_session_factory):
    cfg = Settings(
        database_url="sqlite:///:memory:",
        aws_default_region="ap-southeast-2",
        truvanai_env="development",
        truvanai_eventbridge_secret=TEST_EB_SECRET,
    )
    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    resp = client.post(
        "/api/events/aws-eventbridge",
        headers={"X-TruvanAI-EventBridge-Secret": TEST_EB_SECRET},
        content=b"{not-valid-json",
    )
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert detail == "Invalid EventBridge payload"
    assert "pydantic" not in detail.lower()
    assert "json" not in detail.lower()


def test_cors_strips_wildcard_when_credentials_enabled(db_session_factory, caplog):
    cfg = Settings(
        database_url="sqlite:///:memory:",
        aws_default_region="ap-southeast-2",
        truvanai_env="development",
        truvanai_cors_origins="*,https://app.truvanai.example",
    )
    with caplog.at_level(logging.WARNING):
        app = create_app(session_factory_override=db_session_factory, settings_override=cfg)

    assert any("Wildcard '*' removed from CORS allow_origins" in rec.message for rec in caplog.records)
    client = TestClient(app)

    allowed = client.get("/api/health", headers={"Origin": "https://app.truvanai.example"})
    assert allowed.status_code == 200
    assert allowed.headers.get("access-control-allow-origin") == "https://app.truvanai.example"

    disallowed = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert disallowed.status_code == 200
    assert "access-control-allow-origin" not in disallowed.headers
"""Security & API hardening tests for Fix 5 (DoS/OOM, single-flight jobs, attestation, filtering, EventBridge)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging

import jwt
import pytest
from fastapi.testclient import TestClient

from backend.api.main import create_app
from backend.config import Settings
from backend.db.models import AIRegistry, AgentTelemetry, AWSGovernanceEvent, BackgroundJob

TEST_JWT_SECRET = "truvanai-fix5-security-test-secret-32-bytes"
TEST_EB_SECRET = "truvanai-fix5-eventbridge-secret"


def _make_jwt(
    role: str = "operator",
    sub: str = "real-jwt-user@example.com",
    secret: str = TEST_JWT_SECRET,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": sub,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=30)).timestamp()),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


@pytest.mark.parametrize("bad_window", [-1, 366, 999999999])
def test_telemetry_metrics_rejects_invalid_window_days(db_session_factory, test_settings, bad_window: int):
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.get(f"/api/telemetry/metrics?window_days={bad_window}")
    assert resp.status_code == 422


def test_telemetry_metrics_allows_zero_all_time_window(db_session_factory, test_settings):
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.get("/api/telemetry/metrics?window_days=0")
    assert resp.status_code == 200


def test_telemetry_metrics_ttft_excludes_estimated_on_sqlite(db_session_factory, test_settings):
    now = datetime.now(timezone.utc)
    with db_session_factory() as db:
        db.add_all(
            [
                AgentTelemetry(
                    span_id="span-measured-1",
                    trace_id="trace-ttft-1",
                    agent_name="agent-a",
                    operation_name="invoke_agent",
                    timestamp_start=now,
                    ttft_ms=100.0,
                    attributes_json={"truvanai.ttft_estimated": False},
                ),
                AgentTelemetry(
                    span_id="span-measured-2",
                    trace_id="trace-ttft-1",
                    agent_name="agent-a",
                    operation_name="invoke_agent",
                    timestamp_start=now,
                    ttft_ms=200.0,
                    attributes_json={},
                ),
                AgentTelemetry(
                    span_id="span-estimated-1",
                    trace_id="trace-ttft-1",
                    agent_name="agent-a",
                    operation_name="invoke_agent",
                    timestamp_start=now,
                    ttft_ms=9999.0,
                    attributes_json={"truvanai.ttft_estimated": True},
                ),
            ]
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)
    resp = client.get("/api/telemetry/metrics?window_days=7")
    assert resp.status_code == 200
    assert resp.json()["summary"]["avg_measured_ttft_ms"] == 150.0


def test_enqueue_job_single_flight_deduplication(db_session_factory, test_settings, monkeypatch):
    # Pre-seed an active queued crawl job so the first request deduplicates deterministically
    # without racing the background ThreadPoolExecutor.
    existing_job_id = "existing-crawl-job-123"
    with db_session_factory() as db:
        db.add(
            BackgroundJob(
                job_id=existing_job_id,
                job_type="crawl",
                status="queued",
                created_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.post("/api/actions/crawl?async=true")
    assert resp.status_code == 202
    body = resp.json()
    assert body["job_id"] == existing_job_id
    assert body["job_type"] == "crawl"
    assert body["status"] == "queued"
    assert body["deduplicated"] is True

    # Also verify sequential calls when no active job exists: mock run_crawler_agent to block
    # briefly or check that a running job deduplicates the second call.
    with db_session_factory() as db:
        job = db.query(BackgroundJob).filter(BackgroundJob.job_id == existing_job_id).first()
        job.status = "running"
        db.commit()

    resp2 = client.post("/api/actions/crawl?async=true")
    assert resp2.status_code == 202
    body2 = resp2.json()
    assert body2["job_id"] == existing_job_id
    assert body2["status"] == "running"
    assert body2["deduplicated"] is True


def test_jwt_attestation_non_repudiation_ignores_spoofed_confirmed_by(db_session_factory):
    prod_cfg = Settings(
        database_url="sqlite:///:memory:",
        aws_default_region="ap-southeast-2",
        truvanai_env="production",
        truvanai_jwt_secret=TEST_JWT_SECRET,
        truvanai_eventbridge_secret=TEST_EB_SECRET,
    )
    with db_session_factory() as db:
        db.add(
            AIRegistry(
                system_id="sys-attest-1",
                workload_key="wk-attest-1",
                name="Attest Test Agent",
                is_agent=True,
                risk_tier="medium",
                eu_ai_act_category="limited_risk",
                discovery_source="aws_crawler",
                lifecycle_status="active",
            )
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=prod_cfg)
    client = TestClient(app)

    token = _make_jwt(role="operator", sub="authentic-operator@corp.local")
    resp = client.post(
        "/api/registry/sys-attest-1/attest",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "risk_tier_confirmed": "high",
            "eu_ai_act_confirmed": "high_risk",
            "confirmed_by": "spoofed-admin@evil.local",
            "attestation_notes": "Verified high-risk classification",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["confirmed_by"] == "authentic-operator@corp.local"
    assert data["risk_tier_confirmed"] == "high"
    assert data["eu_ai_act_confirmed"] == "high_risk"

    with db_session_factory() as db:
        evt = (
            db.query(AWSGovernanceEvent)
            .filter(AWSGovernanceEvent.system_id == "sys-attest-1")
            .first()
        )
        assert evt is not None
        assert evt.actor_arn == "authentic-operator@corp.local"
        assert evt.raw_detail_json["confirmed_by"] == "authentic-operator@corp.local"


def test_attested_risk_tier_filtering_and_recommendations(db_session_factory, test_settings):
    with db_session_factory() as db:
        db.add_all(
            [
                AIRegistry(
                    system_id="sys-attested-high",
                    workload_key="wk-attested-high",
                    name="Attested High Agent",
                    is_agent=True,
                    risk_tier="low",
                    risk_tier_confirmed="high",
                    eu_ai_act_category="minimal_risk",
                    eu_ai_act_confirmed="high_risk",
                    current_model="anthropic.claude-3-5-sonnet-20241022-v2:0",
                    recommended_model="anthropic.claude-3-5-haiku-20241022-v1:0",
                    estimated_cost_savings_pct=40.0,
                    discovery_source="aws_crawler",
                    lifecycle_status="active",
                ),
                AIRegistry(
                    system_id="sys-unattested-low",
                    workload_key="wk-unattested-low",
                    name="Unattested Low Agent",
                    is_agent=True,
                    risk_tier="low",
                    risk_tier_confirmed=None,
                    eu_ai_act_category="minimal_risk",
                    eu_ai_act_confirmed=None,
                    current_model="anthropic.claude-3-5-haiku-20241022-v1:0",
                    recommended_model="anthropic.claude-3-5-haiku-20241022-v1:0",
                    estimated_cost_savings_pct=0.0,
                    discovery_source="aws_crawler",
                    lifecycle_status="active",
                ),
            ]
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    high_resp = client.get("/api/registry?risk_tier=high")
    assert high_resp.status_code == 200
    high_ids = [item["system_id"] for item in high_resp.json()]
    assert high_ids == ["sys-attested-high"]

    # Should NOT match old unconfirmed risk_tier="low" once attested as "high"
    low_resp = client.get("/api/registry?risk_tier=low")
    assert low_resp.status_code == 200
    low_ids = [item["system_id"] for item in low_resp.json()]
    assert low_ids == ["sys-unattested-low"]

    # Should also filter by attested eu_ai_act_confirmed
    eu_resp = client.get("/api/registry?eu_ai_act_category=high_risk")
    assert eu_resp.status_code == 200
    assert [item["system_id"] for item in eu_resp.json()] == ["sys-attested-high"]

    recs_resp = client.get("/api/recommendations")
    assert recs_resp.status_code == 200
    items_by_id = {item["system_id"]: item for item in recs_resp.json()["items"]}
    assert items_by_id["sys-attested-high"]["risk_tier"] == "high"
    assert items_by_id["sys-unattested-low"]["risk_tier"] == "low"


def test_eventbridge_invalid_payload_returns_generic_422(db_session_factory):
    cfg = Settings(
        database_url="sqlite:///:memory:",
        aws_default_region="ap-southeast-2",
        truvanai_env="development",
        truvanai_eventbridge_secret=TEST_EB_SECRET,
    )
    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    resp = client.post(
        "/api/events/aws-eventbridge",
        headers={"X-TruvanAI-EventBridge-Secret": TEST_EB_SECRET},
        content=b"{not-valid-json",
    )
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert detail == "Invalid EventBridge payload"
    assert "pydantic" not in detail.lower()
    assert "json" not in detail.lower()


def test_cors_strips_wildcard_when_credentials_enabled(db_session_factory, caplog):
    cfg = Settings(
        database_url="sqlite:///:memory:",
        aws_default_region="ap-southeast-2",
        truvanai_env="development",
        truvanai_cors_origins="*,https://app.truvanai.example",
    )
    with caplog.at_level(logging.WARNING):
        app = create_app(session_factory_override=db_session_factory, settings_override=cfg)

    assert any("Wildcard '*' removed from CORS allow_origins" in rec.message for rec in caplog.records)
    client = TestClient(app)

    allowed = client.get("/api/health", headers={"Origin": "https://app.truvanai.example"})
    assert allowed.status_code == 200
    assert allowed.headers.get("access-control-allow-origin") == "https://app.truvanai.example"

    disallowed = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert disallowed.status_code == 200
    assert "access-control-allow-origin" not in disallowed.headers

