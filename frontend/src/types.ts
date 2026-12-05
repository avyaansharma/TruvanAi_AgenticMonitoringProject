export type TabId = "overview" | "registry" | "observability" | "recommendations";

export interface ComplianceGap {
  clause: string;
  severity: "low" | "medium" | "high" | "critical";
  gap: string;
  remediation: string;
}

export interface Iso42001ControlEntry {
  name: string;
  status: string;
  evidence: string;
}

export interface BehavioralProfile {
  inferred_behavior_class?: string;
  behavior_confidence?: number;
  has_runtime_guardrail?: boolean;
  observed_aws_actions?: string[];
  observed_write_actions?: string[];
  touched_pii_resources?: string[];
  iam_least_privilege_gap?: boolean;
  interleaved_tool_loops?: number;
  read_then_llm_only?: number;
  evidence_sources?: string[];
}

export interface AgentIndicators {
  has_tools_spec?: boolean;
  tool_count?: number;
  has_session_memory?: boolean;
  has_multi_step_traces?: boolean;
  has_write_iam_scope?: boolean;
  uses_agent_runtime?: boolean;
  agent_signal_score?: number;
  behavioral_profile?: BehavioralProfile;
}

export interface RegistrySystem {
  system_id: string;
  workload_key: string;
  name: string;
  description: string;
  business_unit: string;
  owner_email: string;
  lifecycle_status: string;
  environment: string;
  is_agent: boolean;
  ai_type: string;
  autonomy_level: string;
  agent_indicators: AgentIndicators;
  classification_confidence: number;
  classification_rationale: string;
  classification_source: string;
  org_ai_role: string;
  intended_use: string;
  risk_tier: "low" | "medium" | "high" | "prohibited";
  risk_tier_suggested?: string | null;
  risk_tier_confirmed?: "low" | "medium" | "high" | "prohibited" | null;
  eu_ai_act_confirmed?: string | null;
  confirmed_by?: string | null;
  confirmed_at?: string | null;
  attestation_notes?: string | null;
  impact_assessment_status: string;
  pii_exposure: boolean;
  human_oversight_mechanism: string;
  compliance_score: number;
  compliance_gaps: ComplianceGap[];
  aws_account_id: string;
  aws_region: string;
  aws_service: string;
  aws_resource_arns: string[];
  s3_artifact_uris: string[];
  current_model: string;
  model_provider: string;
  data_sources: string[];
  tools_connected: string[];
  iam_permission_scope: string;
  vendor_name: string;
  model_version: string;
  deployment_date: string | null;
  monitoring_enabled: boolean;
  last_discovered_at: string;
  next_review_due: string | null;
  recommended_model: string;
  recommendation_rationale: string;
  estimated_cost_savings_pct: number;
  task_complexity_tier: string;
  recent_telemetry?: TelemetrySpan[];
  // Phase 2 ISO 42001, EU AI Act & Live AWS Config/Logs Governance Fields
  eu_ai_act_category?: string | null;
  data_classification?: string | null;
  guardrails_configured?: string[];
  ssm_parameter_arn?: string | null;
  cloudwatch_log_group?: string | null;
  last_cloudwatch_event_at?: string | null;
  config_drift_detected?: boolean;
  drift_details?: string | null;
  iso42001_controls_matrix?: Record<string, Iso42001ControlEntry>;
  // Phase 3 Crawler v2 Incremental Caching, Wild Discovery & Lifecycle Fields
  discovery_source?: string | null;
  evidence_hash?: string | null;
  last_classified_at?: string | null;
  missing_since?: string | null;
}

export interface AttestationPayload {
  risk_tier_confirmed: "low" | "medium" | "high" | "prohibited";
  eu_ai_act_confirmed?: "minimal_risk" | "limited_risk" | "high_risk" | "unacceptable" | null;
  attestation_notes?: string;
  confirmed_by?: string;
}

export interface TelemetrySpan {
  span_id: string;
  trace_id: string;
  parent_span_id: string | null;
  system_id: string | null;
  workload_key: string;
  conversation_id: string | null;
  timestamp_start: string;
  timestamp_end: string;
  duration_ms: number;
  operation_name: string;
  agent_name: string;
  agent_version: string;
  span_kind: string;
  provider_name: string;
  request_model: string;
  response_model: string;
  input_tokens: number;
  output_tokens: number;
  estimated_cost_usd: number;
  finish_reasons: string[];
  tool_name: string | null;
  tool_call_id: string | null;
  tool_type: string | null;
  step_index: number;
  loop_detected: boolean;
  retry_count: number;
  status_code: string;
  error_type: string | null;
  guardrail_triggered: boolean;
  guardrail_reason: string | null;
  behavior_anomaly_flag: string;
  // Phase 2 OpenTelemetry GenAI Behavioral & Gemini Root-Cause Fields
  service_name?: string | null;
  reasoning_steps_count?: number | null;
  ttft_ms?: number | null;
  ttft_estimated?: boolean;
  tokens_per_second?: number | null;
  policy_violated?: string | null;
  anomaly_summary?: string | null;
  cloudwatch_log_stream?: string | null;
}

export interface TraceGroup {
  trace_id: string;
  agent_name: string;
  workload_key: string;
  system_id: string | null;
  root_operation: string;
  timestamp_start: string;
  total_duration_ms: number;
  total_input_tokens: number;
  total_output_tokens: number;
  total_cost_usd: number;
  span_count: number;
  has_anomaly: boolean;
  anomaly_flags: string[];
  spans: TelemetrySpan[];
}

export interface GovernanceEvent {
  event_id: string;
  event_time: string;
  event_source: string;
  event_name: string;
  aws_region: string;
  actor_arn: string;
  resource_key: string;
  action_taken: string;
  status: string;
  trace_id?: string | null;
}

export interface CrawlActionResponse {
  discovered_count?: number;
  agents_count?: number;
  non_agents_count?: number;
  cached_count?: number;
  reclassified_count?: number;
  gemini_calls_made?: number;
  crawl_duration_ms?: number;
  [key: string]: unknown;
}

export interface JobStatusResponse<T = Record<string, unknown>> {
  job_id: string;
  job_type: string;
  status: "queued" | "running" | "completed" | "failed" | string;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
  result?: T | null;
  error?: string | null;
}

export interface RegistryFilterPreset {
  drift?: "all" | "drifted" | "in_sync";
  lifecycle?: "all" | "active" | "missing_in_aws";
  discoverySource?: string;
  provenance?: "all" | "s3" | "ssm" | "cloudwatch";
  excludeSelfDogfood?: boolean;
  token: number;
}

export interface HealthResponse {
  status: string;
  database_connected: boolean;
  database_configured: boolean;
  aws_region: string;
  aws_credentials_configured: boolean;
  gemini_configured: boolean;
  gemini_model: string;
  public_view_enabled?: boolean;
}

export interface OverviewScope {
  mode: string;
  active_discovered_count: number;
  excluded_counts: {
    self_dogfood: number;
    missing_in_aws: number;
  };
}

export interface AnnexAEvidenceCoverage {
  passing: number;
  partial: number;
  failing: number;
  total: number;
  pass_rate_pct: number;
}

export interface DiscoveryChannelCoverage {
  manifest_registered: number;
  wild_discovered: number;
  total: number;
  manifest_registration_rate_pct: number;
}

export interface ReadinessCount {
  met: number;
  total: number;
  rate_pct: number;
}

export interface GovernanceReadinessCounts {
  assigned_owner: ReadinessCount;
  approved_aiia: ReadinessCount;
  human_oversight: ReadinessCount;
  runtime_guardrails: ReadinessCount;
  monitoring_active: ReadinessCount;
}

export interface FindingsBySeverity {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
  systems_with_critical_findings: number;
}

export interface GovernanceMetrics {
  annex_a_evidence_coverage: AnnexAEvidenceCoverage;
  discovery_channel_coverage: DiscoveryChannelCoverage;
  governance_readiness_counts: GovernanceReadinessCounts;
  findings_by_severity: FindingsBySeverity;
}

export interface CrawlHistoryEntry {
  trace_id: string;
  timestamp: string;
  duration_ms: number;
  run_type: string;
  discovered_count: number;
  cached_count: number;
  reclassified_count: number;
  s3_etag_skipped_count: number;
  gemini_calls_made: number;
}

export interface CrawlPerformance {
  latest_crawl_duration_ms: number | null;
  previous_crawl_duration_ms: number | null;
  duration_delta_ms: number | null;
  latest_run_type: string | null;
  warm_vs_cold_speedup_pct: number | null;
  crawl_history: CrawlHistoryEntry[];
}

export interface CrawlEfficiency {
  cache_hit_rate_pct: number;
  s3_etag_skip_rate_pct: number;
  gemini_calls_made: number;
  reclassified_count: number;
}

export interface ObserverPerformance {
  latest_observe_duration_ms: number | null;
  spans_ingested: number;
  anomalies_detected: number;
  s3_watermark_skip_rate_pct: number;
}

export interface RuntimeSLOBucket {
  trace_count: number;
  span_count: number;
  trace_anomaly_rate_pct: number;
  span_error_rate_pct: number;
  p50_trace_duration_ms: number;
  p95_trace_duration_ms: number;
}

export interface RuntimeObservabilitySLOs {
  discovered: RuntimeSLOBucket;
  self_dogfood: RuntimeSLOBucket;
}

export interface AuditPerformance {
  crawl_performance: CrawlPerformance;
  crawl_efficiency: CrawlEfficiency;
  observer_performance: ObserverPerformance;
  runtime_observability_slos: RuntimeObservabilitySLOs;
}

export interface PricingCoverage {
  priced_tokens: number;
  unpriced_tokens: number;
  pricing_coverage_pct: number;
  pricing_catalog_version: string;
}

export interface FinOpsMetrics extends PricingCoverage {
  observed_total_cost_usd: number;
  platform_self_dogfood_cost_usd: number;
  observed_trace_count: number;
  observed_avg_cost_per_trace_usd: number;
  observed_savings_on_recorded_spend_usd: number;
  spend_weighted_savings_pct: number;
}

export interface OverviewResponse {
  scope?: OverviewScope;
  governance_metrics?: GovernanceMetrics;
  audit_performance?: AuditPerformance;
  finops?: FinOpsMetrics;
  kpis: {
    total_systems: number;
    agents_count: number;
    non_agents_count: number;
    avg_compliance_score: number;
    high_risk_count: number;
    missing_impact_assessment_count: number;
    total_spans: number;
    total_anomalies: number;
    total_tokens: number;
    total_telemetry_cost_usd: number;
    avg_recommended_savings_pct: number;
    // Phase 2 Live AWS & Drift KPIs
    config_drift_count?: number;
    ssm_synced_count?: number;
    cloudwatch_active_count?: number;
    // Phase 3 Crawler v2 & EventBridge KPIs
    self_dogfood_count?: number;
    missing_in_aws_count?: number;
    recent_eventbridge_events_count?: number;
  };
  risk_breakdown: { risk_tier: string; count: number }[];
  business_units: {
    business_unit: string;
    agents: number;
    non_agents: number;
    avg_compliance: number;
  }[];
  recent_anomalies: TelemetrySpan[];
  eu_ai_act_breakdown?: { category: string; count: number }[];
  aws_services?: { aws_service: string; count: number }[];
}

export interface AgentTelemetryBreakdown {
  agent_name: string;
  spans: number;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  anomalies: number;
  guardrails: number;
}

export interface TelemetrySummary {
  total_traces: number;
  total_spans: number;
  total_tokens: number;
  total_cost_usd: number;
  anomalies: number;
  guardrails: number;
  avg_measured_ttft_ms: number | null;
  avg_tps: number | null;
}

export interface TelemetryMetricsResponse {
  summary?: TelemetrySummary;
  anomaly_breakdown: { anomaly_type: string; count: number }[];
  tool_frequency: { tool_name: string; invocations: number }[];
  agent_breakdown: AgentTelemetryBreakdown[];
  audit_performance?: AuditPerformance;
  pricing_coverage?: PricingCoverage;
}

export interface RecommendationItem {
  system_id: string;
  workload_key: string;
  name: string;
  business_unit: string;
  is_agent: boolean;
  risk_tier: string;
  current_model: string;
  recommended_model: string;
  estimated_cost_savings_pct: number;
  task_complexity_tier: string;
  recommendation_rationale: string;
  classification_source: string;
  observed_trace_count?: number;
  observed_cost_usd?: number;
  observed_cost_per_1k_invocations_usd?: number | null;
  observed_savings_on_recorded_spend_usd?: number;
  observed_savings_per_1k_invocations_usd?: number | null;
  current_model_pricing_status?: string;
  recommended_model_pricing_status?: string;
}

export interface RecommendationsResponse {
  total_systems: number;
  optimizable_systems: number;
  avg_savings_pct: number;
  finops?: FinOpsMetrics;
  items: RecommendationItem[];
}

export interface DetectionPRF {
  tp: number;
  fp: number;
  fn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
}

export interface DetectionAccuracy {
  correct: number;
  total: number;
  accuracy: number | null;
}

export interface DetectionMiss {
  name: string;
  resource_type: string;
  note: string;
}

export interface DetectionQualityResponse {
  available: boolean;
  reason?: string;
  phase?: string;
  generated_at?: string | null;
  expected_positives?: number;
  expected_negatives?: number;
  expected_ambiguous?: number;
  overall?: DetectionPRF;
  per_tier?: Record<string, DetectionPRF>;
  agentic_accuracy?: DetectionAccuracy;
  risk_tier_accuracy?: DetectionAccuracy;
  false_positives?: DetectionMiss[];
  false_negatives?: DetectionMiss[];
}
