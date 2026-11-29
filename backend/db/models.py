"""SQLAlchemy 2.0 ORM models for ISO/IEC 42001 AI Registry and OTel Agent Telemetry."""

from __future__ import annotations

import uuid
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

JSONType = JSON().with_variant(JSONB(), "postgresql")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Declarative base for TruvanAI ORM models."""


class AIRegistry(Base):
    """ISO/IEC 42001 (AIMS) aligned AI System Registry."""

    __tablename__ = "ai_registry"

    # Identity & Ownership (ISO 42001 Clause 5.3, Annex A.3)
    system_id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    workload_key: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    business_unit: Mapped[str] = mapped_column(String(120), default="Engineering", index=True)
    owner_email: Mapped[str] = mapped_column(String(200), default="")
    lifecycle_status: Mapped[str] = mapped_column(String(40), default="prod")
    environment: Mapped[str] = mapped_column(String(40), default="production")

    # Agentic vs Non-Agentic Classification
    is_agent: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    ai_type: Mapped[str] = mapped_column(String(64), default="single_shot_llm")
    autonomy_level: Mapped[str] = mapped_column(String(40), default="human_in_loop")
    agent_indicators: Mapped[Dict[str, Any]] = mapped_column(JSONType, default=dict)
    classification_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    classification_rationale: Mapped[str] = mapped_column(Text, default="")
    classification_source: Mapped[str] = mapped_column(String(40), default="heuristic_fallback")

    # ISO/IEC 42001 AIMS Governance & Risk (Clause 6.1, Annex A.5, A.9)
    org_ai_role: Mapped[str] = mapped_column(String(40), default="deployer")
    intended_use: Mapped[str] = mapped_column(Text, default="")
    risk_tier: Mapped[str] = mapped_column(String(24), default="medium", index=True)
    risk_tier_suggested: Mapped[str] = mapped_column(String(20), default="")
    risk_tier_confirmed: Mapped[Optional[str]] = mapped_column(String(20), nullable=True, default=None)
    eu_ai_act_category: Mapped[str] = mapped_column(String(32), default="limited_risk", index=True)
    eu_ai_act_confirmed: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, default=None)
    confirmed_by: Mapped[str] = mapped_column(String(120), default="")
    confirmed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    attestation_notes: Mapped[str] = mapped_column(Text, default="")
    data_classification: Mapped[str] = mapped_column(String(32), default="internal")
    guardrails_configured: Mapped[List[str]] = mapped_column(JSONType, default=list)
    impact_assessment_status: Mapped[str] = mapped_column(String(32), default="not_started")
    pii_exposure: Mapped[bool] = mapped_column(Boolean, default=False)
    human_oversight_mechanism: Mapped[str] = mapped_column(Text, default="")
    compliance_score: Mapped[int] = mapped_column(Integer, default=0)
    compliance_gaps: Mapped[List[Dict[str, Any]]] = mapped_column(JSONType, default=list)
    iso42001_controls_matrix: Mapped[Dict[str, Any]] = mapped_column(JSONType, default=dict)

    # AWS Resources & Provenance (Annex A.4)
    aws_account_id: Mapped[str] = mapped_column(String(32), default="")
    aws_region: Mapped[str] = mapped_column(String(32), default="ap-southeast-2")
    aws_service: Mapped[str] = mapped_column(String(64), default="s3")
    aws_resource_arns: Mapped[List[str]] = mapped_column(JSONType, default=list)
    s3_artifact_uris: Mapped[List[str]] = mapped_column(JSONType, default=list)
    ssm_parameter_arn: Mapped[str] = mapped_column(String(256), default="")
    cloudwatch_log_group: Mapped[str] = mapped_column(String(256), default="")
    last_cloudwatch_event_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    config_drift_detected: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    drift_details: Mapped[str] = mapped_column(Text, default="")
    current_model: Mapped[str] = mapped_column(String(120), default="")
    model_provider: Mapped[str] = mapped_column(String(64), default="")
    data_sources: Mapped[List[str]] = mapped_column(JSONType, default=list)
    tools_connected: Mapped[List[str]] = mapped_column(JSONType, default=list)
    iam_permission_scope: Mapped[str] = mapped_column(String(32), default="read_only")

    # Lifecycle & Supply Chain (Annex A.6, A.10, Clause 9)
    vendor_name: Mapped[str] = mapped_column(String(120), default="")
    model_version: Mapped[str] = mapped_column(String(64), default="1.0.0")
    deployment_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    monitoring_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    last_discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow
    )
    last_classified_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    missing_since: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    evidence_hash: Mapped[str] = mapped_column(String(64), default="")
    s3_etag_hash: Mapped[str] = mapped_column(String(64), default="")
    discovery_source: Mapped[str] = mapped_column(String(40), default="s3_manifest", index=True)
    next_review_due: Mapped[Optional[date]] = mapped_column(Date, nullable=True)

    # Model-Fit Recommendation
    recommended_model: Mapped[str] = mapped_column(String(120), default="")
    recommendation_rationale: Mapped[str] = mapped_column(Text, default="")
    estimated_cost_savings_pct: Mapped[float] = mapped_column(Float, default=0.0)
    task_complexity_tier: Mapped[str] = mapped_column(String(32), default="moderate")

    telemetry_spans: Mapped[List["AgentTelemetry"]] = relationship(
        back_populates="system", cascade="all, delete-orphan"
    )


class AgentTelemetry(Base):
    """OpenTelemetry GenAI Semantic Conventions telemetry store for AI agents & crawlers."""

    __tablename__ = "agent_telemetry"

    # OTel Trace Identity
    span_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    trace_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    parent_span_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    system_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("ai_registry.system_id", ondelete="SET NULL"), nullable=True, index=True
    )
    workload_key: Mapped[str] = mapped_column(String(128), default="", index=True)
    conversation_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    timestamp_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )
    timestamp_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)

    # OTel GenAI Agent & Operation
    operation_name: Mapped[str] = mapped_column(String(64), default="invoke_agent", index=True)
    agent_name: Mapped[str] = mapped_column(String(160), default="", index=True)
    agent_version: Mapped[str] = mapped_column(String(64), default="1.0.0")
    service_name: Mapped[str] = mapped_column(String(120), default="")
    span_kind: Mapped[str] = mapped_column(String(24), default="INTERNAL")

    # Model & Token Economics
    provider_name: Mapped[str] = mapped_column(String(64), default="")
    request_model: Mapped[str] = mapped_column(String(120), default="")
    response_model: Mapped[str] = mapped_column(String(120), default="")
    input_tokens: Mapped[int] = mapped_column(Integer, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0)
    estimated_cost_usd: Mapped[float] = mapped_column(Float, default=0.0)
    ttft_ms: Mapped[float] = mapped_column(Float, default=0.0)
    tokens_per_second: Mapped[float] = mapped_column(Float, default=0.0)
    finish_reasons: Mapped[List[str]] = mapped_column(JSONType, default=list)

    # Tool & Reasoning Behavior
    tool_name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    tool_call_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    tool_type: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    step_index: Mapped[int] = mapped_column(Integer, default=0)
    reasoning_steps_count: Mapped[int] = mapped_column(Integer, default=0)
    loop_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    retry_count: Mapped[int] = mapped_column(Integer, default=0)

    # Safety, Status & Anomalies
    status_code: Mapped[str] = mapped_column(String(16), default="OK")
    error_type: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    guardrail_triggered: Mapped[bool] = mapped_column(Boolean, default=False)
    guardrail_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    policy_violated: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    anomaly_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    cloudwatch_log_stream: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    behavior_anomaly_flag: Mapped[str] = mapped_column(String(48), default="none", index=True)
    attributes_json: Mapped[Dict[str, Any]] = mapped_column(JSONType, default=dict)

    system: Mapped[Optional[AIRegistry]] = relationship(back_populates="telemetry_spans")

    __table_args__ = (
        Index("ix_agent_telemetry_trace_step", "trace_id", "step_index"),
        Index(
            "ix_agent_telemetry_wk_op_ts",
            "workload_key",
            "operation_name",
            "timestamp_start",
        ),
    )


class AWSGovernanceEvent(Base):
    """Real-time AWS EventBridge / CloudTrail AI governance event audit log."""

    __tablename__ = "aws_governance_events"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    event_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True
    )
    event_source: Mapped[str] = mapped_column(String(120), default="")
    event_name: Mapped[str] = mapped_column(String(120), default="", index=True)
    aws_region: Mapped[str] = mapped_column(String(32), default="ap-southeast-2")
    aws_account_id: Mapped[str] = mapped_column(String(32), default="")
    actor_arn: Mapped[str] = mapped_column(String(256), default="")
    resource_key: Mapped[str] = mapped_column(String(160), default="", index=True)
    system_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    action_taken: Mapped[str] = mapped_column(String(80), default="")
    status: Mapped[str] = mapped_column(String(32), default="processed")
    trace_id: Mapped[str] = mapped_column(String(64), default="")
    raw_detail_json: Mapped[Dict[str, Any]] = mapped_column(JSONType, default=dict)


class S3IngestionWatermark(Base):
    """Lightweight S3 trace ingestion watermark to avoid scanning `agent_telemetry.attributes_json`."""

    __tablename__ = "s3_ingestion_watermarks"

    s3_key: Mapped[str] = mapped_column(String(512), primary_key=True)
    s3_etag: Mapped[str] = mapped_column(String(128), default="")
    trace_id: Mapped[str] = mapped_column(String(64), default="")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class BackgroundJob(Base):
    """Persistent background job state for async crawl/observe operations."""

    __tablename__ = "background_jobs"

    job_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    job_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(24), index=True, default="queued")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    result_json: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONType, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
