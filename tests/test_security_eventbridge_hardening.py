"""Security hardening tests for EventBridge trigger: attestation preservation, s3_manifest preservation, scoped PutParameter, and atomic dedup."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from backend.aws.eventbridge_trigger import process_eventbridge_event
from backend.db.models import AIRegistry, AWSGovernanceEvent


def _fake_classification_result() -> SimpleNamespace:
    return SimpleNamespace(
        is_agent=True,
        ai_type="agent",
        autonomy_level="autonomous",
        agent_indicators={"has_tools": True},
        classification_confidence=0.92,
        classification_rationale="Test classification",
        classification_source="heuristic_fallback",
        org_ai_role="deployer",
        intended_use="test",
        risk_tier="high",
        eu_ai_act_category="high_risk",
        data_classification="internal",
        guardrails_configured=[],
        impact_assessment_status="not_started",
        pii_exposure=False,
        human_oversight_mechanism="",
        compliance_score=75,
        compliance_gaps=[],
        iso42001_controls_matrix={},
        recommended_model="gemini-3.5-flash-lite",
        recommendation_rationale="ok",
        estimated_cost_savings_pct=0.0,
        task_complexity_tier="moderate",
    )


def test_eventbridge_preserves_human_attestation_fields_on_update(
    db_session_factory, test_settings, monkeypatch
) -> None:
    """Human attestation columns must never be clobbered by EventBridge ON CONFLICT DO UPDATE."""
    confirmed_ts = datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone.utc)
    with db_session_factory() as db:
        db.add(
            AIRegistry(
                system_id="sys-attested-1",
                workload_key="live-bedrock-agent-attested",
                name="AttestedAgent",
                discovery_source="live_aws_api",
                risk_tier="medium",
                risk_tier_confirmed="low",
                eu_ai_act_confirmed="minimal_risk",
                confirmed_by="ciso@truvanai.example",
                confirmed_at=confirmed_ts,
                attestation_notes="Reviewed and signed off by governance committee.",
            )
        )
        db.commit()

    monkeypatch.setattr(
        "backend.aws.eventbridge_trigger.classify_and_recommend",
        lambda *_a, **_kw: _fake_classification_result(),
    )

    envelope = {
        "id": "evt-attest-preserve-1",
        "source": "aws.bedrock",
        "detail-type": "AWS API Call via CloudTrail",
        "region": "ap-southeast-2",
        "account": "123456789012",
        "detail": {
            "eventSource": "bedrock.amazonaws.com",
            "eventName": "UpdateAgent",
            "requestParameters": {
                "agentId": "agent-attested",
                "agentName": "AttestedAgent",
            },
        },
    }
    res = process_eventbridge_event(
        envelope=envelope, session_factory=db_session_factory, settings=test_settings
    )
    assert res["status"] == "processed"

    with db_session_factory() as db:
        row = db.query(AIRegistry).filter_by(workload_key="live-bedrock-agent-attested").one()
        assert row.system_id == "sys-attested-1"
        assert row.risk_tier_confirmed == "low"
        assert row.eu_ai_act_confirmed == "minimal_risk"
        assert row.confirmed_by == "ciso@truvanai.example"
        assert row.confirmed_at is not None
        assert row.attestation_notes == "Reviewed and signed off by governance committee."


def test_eventbridge_preserves_s3_manifest_curated_metadata(
    db_session_factory, test_settings, monkeypatch
) -> None:
    """Curated s3_manifest metadata fields must be preserved when an AWS EventBridge event arrives."""
    with db_session_factory() as db:
        db.add(
            AIRegistry(
                system_id="sys-s3-curated-1",
                workload_key="live-bedrock-curated-agent",
                name="CuratedAgent",
                discovery_source="s3_manifest",
                owner_email="ai-owner@truvanai.example",
                business_unit="Fraud & Risk",
                impact_assessment_status="completed",
                human_oversight_mechanism="Human analyst sign-off for actions > $500.",
            )
        )
        db.commit()

    monkeypatch.setattr(
        "backend.aws.eventbridge_trigger.classify_and_recommend",
        lambda *_a, **_kw: _fake_classification_result(),
    )

    envelope = {
        "id": "evt-s3-preserve-1",
        "source": "aws.bedrock",
        "detail-type": "AWS API Call via CloudTrail",
        "region": "ap-southeast-2",
        "account": "123456789012",
        "detail": {
            "eventSource": "bedrock.amazonaws.com",
            "eventName": "UpdateAgent",
            "requestParameters": {
                "agentId": "curated-agent",
                "agentName": "CuratedAgent",
            },
        },
    }
    res = process_eventbridge_event(
        envelope=envelope, session_factory=db_session_factory, settings=test_settings
    )
    assert res["status"] == "processed"
    assert res["affected_system"]["discovery_source"] == "s3_manifest"

    with db_session_factory() as db:
        row = db.query(AIRegistry).filter_by(workload_key="live-bedrock-curated-agent").one()
        assert row.discovery_source == "s3_manifest"
        assert row.owner_email == "ai-owner@truvanai.example"
        assert row.business_unit == "Fraud & Risk"
        assert row.impact_assessment_status == "completed"
        assert row.human_oversight_mechanism == "Human analyst sign-off for actions > $500."


def test_eventbridge_ignores_non_truvanai_ssm_put_parameter(
    db_session_factory, test_settings, monkeypatch
) -> None:
    """Non-TruvanAI SSM PutParameter events (e.g. /app/db/password) must be ignored without creating AIRegistry or calling classifier."""
    calls = 0

    def _fail_if_called(*_a, **_kw):
        nonlocal calls
        calls += 1
        return _fake_classification_result()

    monkeypatch.setattr("backend.aws.eventbridge_trigger.classify_and_recommend", _fail_if_called)

    envelope = {
        "id": "evt-ssm-non-truvanai-1",
        "source": "aws.ssm",
        "detail-type": "AWS API Call via CloudTrail",
        "region": "ap-southeast-2",
        "account": "123456789012",
        "detail": {
            "eventSource": "ssm.amazonaws.com",
            "eventName": "PutParameter",
            "requestParameters": {
                "name": "/app/db/password",
                "value": "super-secret-db-password",
            },
        },
    }
    res = process_eventbridge_event(
        envelope=envelope, session_factory=db_session_factory, settings=test_settings
    )
    assert res["status"] == "ignored"
    assert res["event"]["action_taken"] == "ignored_unsupported"
    assert res["affected_system"] is None
    assert calls == 0

    with db_session_factory() as db:
        assert db.query(AIRegistry).count() == 0
        ev = db.query(AWSGovernanceEvent).filter_by(event_id="evt-ssm-non-truvanai-1").one()
        assert ev.status == "ignored"


def test_eventbridge_atomic_dedup_prevents_duplicate_classification(
    db_session_factory, test_settings, monkeypatch
) -> None:
    """Duplicate event_id must be atomically deduplicated before calling classify_and_recommend."""
    calls = 0

    def _counting_classify(*_a, **_kw):
        nonlocal calls
        calls += 1
        return _fake_classification_result()

    monkeypatch.setattr("backend.aws.eventbridge_trigger.classify_and_recommend", _counting_classify)

    envelope = {
        "id": "evt-atomic-dedup-1",
        "source": "aws.bedrock",
        "detail-type": "AWS API Call via CloudTrail",
        "region": "ap-southeast-2",
        "account": "123456789012",
        "detail": {
            "eventSource": "bedrock.amazonaws.com",
            "eventName": "CreateAgent",
            "requestParameters": {
                "agentId": "dedup-agent-1",
                "agentName": "DedupAgent",
            },
        },
    }

    first = process_eventbridge_event(
        envelope=envelope, session_factory=db_session_factory, settings=test_settings
    )
    assert first["status"] == "processed"
    assert calls == 1

    second = process_eventbridge_event(
        envelope=envelope, session_factory=db_session_factory, settings=test_settings
    )
    assert second["status"] == "duplicate_ignored"
    assert second["event_id"] == "evt-atomic-dedup-1"
    assert calls == 1
