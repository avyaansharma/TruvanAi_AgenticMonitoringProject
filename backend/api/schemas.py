"""Pydantic response schemas for TruvanAI API."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    status: str
    database_connected: bool
    database_configured: bool
    aws_region: str
    aws_credentials_configured: bool
    gemini_configured: bool
    gemini_model: str
    public_view_enabled: bool = False


class RegistrySummary(BaseModel):
    system_id: str
    workload_key: str
    name: str
    description: str
    business_unit: str
    owner_email: str
    lifecycle_status: str
    environment: str
    is_agent: bool
    ai_type: str
    autonomy_level: str
    agent_indicators: Dict[str, Any]
    classification_confidence: float
    classification_rationale: str
    classification_source: str
    org_ai_role: str
    intended_use: str
    risk_tier: str
    risk_tier_suggested: str = ""
    risk_tier_confirmed: Optional[str] = None
    eu_ai_act_category: str = "limited_risk"
    eu_ai_act_confirmed: Optional[str] = None
    confirmed_by: str = ""
    confirmed_at: Optional[datetime] = None
    attestation_notes: str = ""
    data_classification: str = "internal"
    guardrails_configured: List[str] = []
    impact_assessment_status: str
    pii_exposure: bool
    human_oversight_mechanism: str
    compliance_score: int
    compliance_gaps: List[Dict[str, Any]]
    iso42001_controls_matrix: Dict[str, Any] = {}
    aws_account_id: str
    aws_region: str
    aws_service: str
    aws_resource_arns: List[str]
    s3_artifact_uris: List[str]
    ssm_parameter_arn: str = ""
    cloudwatch_log_group: str = ""
    last_cloudwatch_event_at: Optional[datetime] = None
    config_drift_detected: bool = False
    drift_details: str = ""
    current_model: str
    model_provider: str
    data_sources: List[str]
    tools_connected: List[str]
    iam_permission_scope: str
    vendor_name: str
    model_version: str
    deployment_date: Optional[date] = None
    monitoring_enabled: bool
    last_discovered_at: datetime
    last_classified_at: Optional[datetime] = None
    missing_since: Optional[datetime] = None
    evidence_hash: str = ""
    discovery_source: str = "s3_manifest"
    next_review_due: Optional[date] = None
    recommended_model: str
    recommendation_rationale: str
    estimated_cost_savings_pct: float
    task_complexity_tier: str


class AttestationIn(BaseModel):
    risk_tier_confirmed: Literal["low", "medium", "high", "prohibited"]
    eu_ai_act_confirmed: Optional[
        Literal["minimal_risk", "limited_risk", "high_risk", "unacceptable"]
    ] = None
    attestation_notes: str = Field(default="", max_length=4000)
    confirmed_by: Optional[str] = Field(default=None, max_length=120)


AIRegistryOut = RegistrySummary


class TelemetrySpanOut(BaseModel):
    span_id: str
    trace_id: str
    parent_span_id: Optional[str] = None
    system_id: Optional[str] = None
    workload_key: str
    conversation_id: Optional[str] = None
    timestamp_start: datetime
    timestamp_end: datetime
    duration_ms: float
    operation_name: str
    agent_name: str
    agent_version: str
    service_name: str = ""
    span_kind: str
    provider_name: str
    request_model: str
    response_model: str
    input_tokens: int
    output_tokens: int
    estimated_cost_usd: float
    ttft_ms: float = 0.0
    ttft_estimated: bool = False
    tokens_per_second: float = 0.0
    finish_reasons: List[str]
    tool_name: Optional[str] = None
    tool_call_id: Optional[str] = None
    tool_type: Optional[str] = None
    step_index: int
    reasoning_steps_count: int = 0
    loop_detected: bool
    retry_count: int
    status_code: str
    error_type: Optional[str] = None
    guardrail_triggered: bool
    guardrail_reason: Optional[str] = None
    policy_violated: Optional[str] = None
    anomaly_summary: Optional[str] = None
    cloudwatch_log_stream: Optional[str] = None
    behavior_anomaly_flag: str


class TraceGroupOut(BaseModel):
    trace_id: str
    agent_name: str
    workload_key: str
    system_id: Optional[str] = None
    root_operation: str
    timestamp_start: datetime
    total_duration_ms: float
    total_input_tokens: int
    total_output_tokens: int
    total_cost_usd: float
    span_count: int
    has_anomaly: bool
    anomaly_flags: List[str]
    spans: List[TelemetrySpanOut]


class GovernanceEventOut(BaseModel):
    event_id: str
    event_time: datetime
    event_source: str
    event_name: str
    aws_region: str
    actor_arn: str
    resource_key: str
    action_taken: str
    status: str
    trace_id: str


class EventBridgeEnvelopeIn(BaseModel):
    id: Optional[str] = Field(default=None, max_length=64)
    source: str = Field(..., min_length=1, max_length=128)
    detail_type: Optional[str] = Field(default=None, alias="detail-type", max_length=128)
    region: Optional[str] = Field(default=None, max_length=64)
    account: Optional[str] = Field(default=None, max_length=32)
    time: Optional[str] = Field(default=None, max_length=64)
    detail: Dict[str, Any] = Field(default_factory=dict)

    model_config = ConfigDict(populate_by_name=True, extra="ignore")


class JobStatusOut(BaseModel):
    job_id: str
    job_type: str
    status: str
    created_at: str
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


class ScopeOut(BaseModel):
    mode: str = "active_discovered"
    active_discovered_count: int = 0
    excluded_counts: Dict[str, int] = Field(default_factory=dict)


class AnnexAEvidenceCoverageOut(BaseModel):
    passing: int = 0
    partial: int = 0
    failing: int = 0
    total: int = 0
    pass_rate_pct: float = 0.0


class DiscoveryChannelCoverageOut(BaseModel):
    manifest_registered: int = 0
    wild_discovered: int = 0
    total: int = 0
    manifest_registration_rate_pct: float = 0.0


class ReadinessCountOut(BaseModel):
    met: int = 0
    total: int = 0
    rate_pct: float = 0.0


class GovernanceReadinessCountsOut(BaseModel):
    assigned_owner: ReadinessCountOut = Field(default_factory=ReadinessCountOut)
    approved_aiia: ReadinessCountOut = Field(default_factory=ReadinessCountOut)
    human_oversight: ReadinessCountOut = Field(default_factory=ReadinessCountOut)
    runtime_guardrails: ReadinessCountOut = Field(default_factory=ReadinessCountOut)
    monitoring_active: ReadinessCountOut = Field(default_factory=ReadinessCountOut)


class FindingsBySeverityOut(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    total: int = 0
    systems_with_critical_findings: int = 0


class GovernanceMetricsOut(BaseModel):
    annex_a_evidence_coverage: AnnexAEvidenceCoverageOut = Field(default_factory=AnnexAEvidenceCoverageOut)
    discovery_channel_coverage: DiscoveryChannelCoverageOut = Field(default_factory=DiscoveryChannelCoverageOut)
    governance_readiness_counts: GovernanceReadinessCountsOut = Field(default_factory=GovernanceReadinessCountsOut)
    findings_by_severity: FindingsBySeverityOut = Field(default_factory=FindingsBySeverityOut)


class CrawlHistoryEntryOut(BaseModel):
    trace_id: str
    timestamp: str
    duration_ms: float
    run_type: str
    discovered_count: int = 0
    cached_count: int = 0
    reclassified_count: int = 0
    s3_etag_skipped_count: int = 0
    gemini_calls_made: int = 0


class CrawlPerformanceOut(BaseModel):
    latest_crawl_duration_ms: Optional[float] = None
    previous_crawl_duration_ms: Optional[float] = None
    duration_delta_ms: Optional[float] = None
    latest_run_type: Optional[str] = None
    warm_vs_cold_speedup_pct: Optional[float] = None
    crawl_history: List[CrawlHistoryEntryOut] = Field(default_factory=list)


class CrawlEfficiencyOut(BaseModel):
    cache_hit_rate_pct: float = 0.0
    s3_etag_skip_rate_pct: float = 0.0
    gemini_calls_made: int = 0
    reclassified_count: int = 0


class ObserverPerformanceOut(BaseModel):
    latest_observe_duration_ms: Optional[float] = None
    spans_ingested: int = 0
    anomalies_detected: int = 0
    s3_watermark_skip_rate_pct: float = 0.0


class RuntimeSLOBucketOut(BaseModel):
    trace_count: int = 0
    span_count: int = 0
    trace_anomaly_rate_pct: float = 0.0
    span_error_rate_pct: float = 0.0
    p50_trace_duration_ms: float = 0.0
    p95_trace_duration_ms: float = 0.0


class RuntimeObservabilitySLOsOut(BaseModel):
    discovered: RuntimeSLOBucketOut = Field(default_factory=RuntimeSLOBucketOut)
    self_dogfood: RuntimeSLOBucketOut = Field(default_factory=RuntimeSLOBucketOut)


class AuditPerformanceOut(BaseModel):
    crawl_performance: CrawlPerformanceOut = Field(default_factory=CrawlPerformanceOut)
    crawl_efficiency: CrawlEfficiencyOut = Field(default_factory=CrawlEfficiencyOut)
    observer_performance: ObserverPerformanceOut = Field(default_factory=ObserverPerformanceOut)
    runtime_observability_slos: RuntimeObservabilitySLOsOut = Field(default_factory=RuntimeObservabilitySLOsOut)


class PricingCoverageOut(BaseModel):
    priced_tokens: int = 0
    unpriced_tokens: int = 0
    pricing_coverage_pct: float = 100.0
    pricing_catalog_version: str = ""


class FinOpsMetricsOut(BaseModel):
    observed_total_cost_usd: float = 0.0
    platform_self_dogfood_cost_usd: float = 0.0
    observed_trace_count: int = 0
    observed_avg_cost_per_trace_usd: float = 0.0
    observed_savings_on_recorded_spend_usd: float = 0.0
    spend_weighted_savings_pct: float = 0.0
    priced_tokens: int = 0
    unpriced_tokens: int = 0
    pricing_coverage_pct: float = 100.0
    pricing_catalog_version: str = ""
