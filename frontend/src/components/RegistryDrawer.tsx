import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cloud,
  CloudOff,
  Database,
  ExternalLink,
  GitCompareArrows,
  Hash,
  Radio,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
  X,
  XCircle,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import type { AttestationPayload, RegistrySystem, TelemetrySpan } from "../types";
import {
  AgentBadge,
  AiiaStatusBadge,
  AnomalyBadge,
  AwsProvenancePills,
  CompliancePill,
  ConfigDriftBadge,
  DataClassificationChip,
  DiscoverySourceBadge,
  EuAiActBadge,
  MissingInAwsBadge,
  RiskBadge,
  SourceChip,
} from "./Badges";

interface RegistryDrawerProps {
  system: RegistrySystem | null;
  readOnly?: boolean;
  onClose: () => void;
  onViewTraces?: (agentOrWorkloadKey: string) => void;
  onAttestSystem?: (systemId: string, payload: AttestationPayload) => Promise<void>;
}

function formatTimestamp(iso?: string | null): string {
  if (!iso) return "N/A";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/**
 * Reconcile trace costs without double-counting parent `invoke_agent` rollups
 * when child LLM (`chat` / non-invoke_agent) spans carry individual costs.
 */
function computeReconciledTelemetryCost(spans: TelemetrySpan[]): number {
  const byTrace = new Map<string, TelemetrySpan[]>();
  for (const sp of spans) {
    const list = byTrace.get(sp.trace_id) || [];
    list.push(sp);
    byTrace.set(sp.trace_id, list);
  }
  let total = 0;
  for (const group of byTrace.values()) {
    const childCost = group
      .filter((s) => s.parent_span_id !== null && (s.estimated_cost_usd || 0) > 0)
      .reduce((acc, s) => acc + (s.estimated_cost_usd || 0), 0);
    if (childCost > 0) {
      total += childCost;
    } else {
      total += group.reduce((acc, s) => acc + (s.estimated_cost_usd || 0), 0);
    }
  }
  return total;
}

export function RegistryDrawer({
  system,
  readOnly = false,
  onClose,
  onViewTraces,
  onAttestSystem,
}: RegistryDrawerProps) {
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const [recentTelemetry, setRecentTelemetry] = useState<TelemetrySpan[]>([]);
  const [telemetryLoading, setTelemetryLoading] = useState(false);
  const [showAllArtifacts, setShowAllArtifacts] = useState(false);
  const [attestRisk, setAttestRisk] = useState<"low" | "medium" | "high" | "prohibited">("medium");
  const [attestEu, setAttestEu] = useState<
    "minimal_risk" | "limited_risk" | "high_risk" | "unacceptable"
  >("limited_risk");
  const [attestNotes, setAttestNotes] = useState("");
  const [attesting, setAttesting] = useState(false);
  const [attestError, setAttestError] = useState<string | null>(null);

  useEffect(() => {
    if (!system) return;
    setAttestRisk(system.risk_tier_confirmed || system.risk_tier || "medium");
    const euVal = (system.eu_ai_act_confirmed || system.eu_ai_act_category || "limited_risk").toLowerCase();
    if (
      euVal === "minimal_risk" ||
      euVal === "limited_risk" ||
      euVal === "high_risk" ||
      euVal === "unacceptable"
    ) {
      setAttestEu(euVal);
    } else {
      setAttestEu("limited_risk");
    }
    setAttestNotes(system.attestation_notes || "");
    setAttestError(null);
  }, [system?.system_id, system?.confirmed_at]);

  // Escape key dismissal, body scroll lock, and focus management
  useEffect(() => {
    if (!system) return;

    const previouslyFocused = document.activeElement as HTMLElement | null;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    closeButtonRef.current?.focus();

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    }

    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      document.body.style.overflow = prevOverflow;
      previouslyFocused?.focus();
    };
  }, [system?.system_id, onClose]);

  // Fetch live per-system telemetry via /api/registry/{system_id}
  useEffect(() => {
    if (!system) {
      setRecentTelemetry([]);
      setShowAllArtifacts(false);
      return;
    }

    const controller = new AbortController();
    setTelemetryLoading(true);
    setShowAllArtifacts(false);

    api
      .registryDetail(system.system_id, controller.signal)
      .then((detail) => {
        setRecentTelemetry(detail.recent_telemetry || []);
      })
      .catch(() => {
        setRecentTelemetry(system.recent_telemetry || []);
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setTelemetryLoading(false);
        }
      });

    return () => controller.abort();
  }, [system?.system_id, system?.last_discovered_at]);

  const telemetryTotalCost = useMemo(
    () => computeReconciledTelemetryCost(recentTelemetry),
    [recentTelemetry]
  );

  if (!system) return null;

  const indicators = system.agent_indicators || {};
  const indicatorChips = [
    { label: "OpenAPI / Tool Spec", active: Boolean(indicators.has_tools_spec) },
    { label: "Session Memory", active: Boolean(indicators.has_session_memory) },
    { label: "Multi-Step Traces", active: Boolean(indicators.has_multi_step_traces) },
    { label: "Write IAM Scope", active: Boolean(indicators.has_write_iam_scope) },
    { label: "Agent Runtime", active: Boolean(indicators.uses_agent_runtime) },
  ];

  const visibleArtifacts = showAllArtifacts
    ? system.s3_artifact_uris
    : system.s3_artifact_uris.slice(0, 6);
  const hiddenArtifactCount = Math.max(0, system.s3_artifact_uris.length - 6);

  const telemetryAnomalies = recentTelemetry.filter(
    (s) => s.behavior_anomaly_flag !== "none"
  ).length;

  const controlsEntries = Object.entries(system.iso42001_controls_matrix || {}).sort(([a], [b]) =>
    a.localeCompare(b, undefined, { numeric: true })
  );
  const controlsPassed = controlsEntries.filter(
    ([, c]) => c.status.toLowerCase() === "pass" || c.status.toLowerCase() === "compliant"
  ).length;

  const guardrails = system.guardrails_configured || [];
  const isMissingInAws =
    system.lifecycle_status === "missing_in_aws" || Boolean(system.missing_since);

  // Match both agent traces (agent_name) and non-agent traces (workload_key) cleanly
  const traceFilterTarget = system.is_agent ? system.name : system.workload_key;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/55 backdrop-blur-[1px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="registry-drawer-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div className="animate-drawer-in relative flex h-full w-full max-w-2xl flex-col overflow-y-auto border-l border-[var(--color-border)] bg-[var(--color-card)] p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4 border-b border-[var(--color-border)] pb-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <AgentBadge isAgent={system.is_agent} />
              <RiskBadge risk={system.risk_tier} />
              <EuAiActBadge category={system.eu_ai_act_category} />
              <AiiaStatusBadge status={system.impact_assessment_status} />
              <DataClassificationChip classification={system.data_classification} />
              <DiscoverySourceBadge source={system.discovery_source} />
              <ConfigDriftBadge drifted={system.config_drift_detected} />
              <MissingInAwsBadge
                lifecycleStatus={system.lifecycle_status}
                missingSince={system.missing_since}
              />
              <SourceChip
                source={system.classification_source}
                confirmed={Boolean(system.risk_tier_confirmed)}
              />
            </div>
            <h2
              id="registry-drawer-title"
              className="mt-2 text-xl font-bold text-[var(--color-heading)]"
            >
              {system.name}
            </h2>
            <p className="font-mono-code text-xs text-[var(--color-muted-foreground)]">
              {system.workload_key} • {system.aws_region} • {system.aws_service} •{" "}
              {system.environment} ({system.lifecycle_status})
            </p>
          </div>
          <div className="flex items-center gap-2">
            {onViewTraces && (
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onViewTraces(traceFilterTarget);
                }}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 text-xs font-semibold text-[var(--color-primary)] transition-colors hover:bg-[var(--color-muted)] focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
              >
                <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                View Traces
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </button>
            )}
            <button
              ref={closeButtonRef}
              type="button"
              onClick={onClose}
              aria-label="Close system detail drawer (Escape)"
              title="Close (Esc)"
              className="cursor-pointer rounded-lg border border-[var(--color-border)] p-2 text-[var(--color-muted-foreground)] transition-colors hover:bg-[var(--color-muted)] hover:text-[var(--color-foreground)] focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        <div className="mt-5 space-y-5 text-sm">
          {/* Preliminary Automated Assessment Disclaimer */}
          <section
            aria-label="Preliminary automated assessment notice"
            className="rounded-lg border border-blue-200 bg-blue-50/70 p-3 text-xs text-blue-950 dark:border-blue-800/80 dark:bg-blue-950/35 dark:text-blue-200"
          >
            <div className="font-semibold">Preliminary Automated Assessment — Not Legal Advice</div>
            <p className="mt-1 leading-relaxed text-[11px] opacity-90">
              Risk tiers, EU AI Act categories, and ISO/IEC 42001 signals are automated technical
              and metadata evidence signals derived from cloud artifacts. Organizational controls
              (AI policies, staff competence, stakeholder reporting) are not auto-verified by cloud
              crawling and require human/auditor attestation.
            </p>
          </section>

          {/* Missing in AWS Lifecycle Warning */}
          {isMissingInAws && (
            <section
              role="alert"
              className="rounded-lg border border-amber-400 bg-amber-50/90 p-3.5 text-xs text-amber-950 dark:border-amber-700 dark:bg-amber-950/50 dark:text-amber-200"
            >
              <div className="flex items-center gap-2 font-bold uppercase tracking-wide">
                <CloudOff className="h-4 w-4 shrink-0" aria-hidden="true" />
                Decommissioned / Missing in AWS (ISO 42001 Annex A.6)
              </div>
              <p className="mt-1.5 leading-relaxed">
                This workload was not observed during the latest AWS discovery crawl
                {system.missing_since ? ` (missing since ${formatTimestamp(system.missing_since)})` : ""}.
                Confirm formal decommissioning or restore the AWS resource.
              </p>
            </section>
          )}

          {/* Config Drift Alert Banner */}
          {system.config_drift_detected && (
            <section
              role="alert"
              className="rounded-lg border border-rose-400 bg-rose-50/90 p-3.5 text-xs text-rose-950 dark:border-rose-700 dark:bg-rose-950/50 dark:text-rose-200"
            >
              <div className="flex items-center gap-2 font-bold uppercase tracking-wide">
                <GitCompareArrows className="h-4 w-4 shrink-0" aria-hidden="true" />
                Configuration Drift Detected (SSM Parameter Store vs. S3 Manifest)
              </div>
              <p className="mt-1.5 leading-relaxed">
                {system.drift_details ||
                  "Live SSM runtime configuration diverges from the approved S3 deployment manifest. Reconcile under ISO 42001 Annex A.6.2."}
              </p>
            </section>
          )}

          {/* Overview & Classification Evidence */}
          <section>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[var(--color-muted-foreground)]">
              System Overview &amp; Classification Evidence
            </h3>
            <p className="mt-1.5 leading-relaxed">{system.description}</p>

            {system.intended_use && (
              <p className="mt-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-background)]/70 px-3 py-2 text-xs">
                <strong className="text-[var(--color-heading)]">Declared Intended Use:</strong>{" "}
                {system.intended_use}
              </p>
            )}

            <div className="mt-3 rounded-lg border border-[var(--color-border)] bg-[var(--color-muted)]/50 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold">
                  AI Type: <code className="font-mono-code">{system.ai_type}</code>
                </span>
                <span>
                  Autonomy: <code className="font-mono-code">{system.autonomy_level}</code>
                </span>
                <span>
                  Confidence:{" "}
                  <strong className="font-mono-code tabular-nums">
                    {Math.round((system.classification_confidence || 0) * 100)}%
                  </strong>
                </span>
              </div>

              {/* Structural Agentic Signals */}
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {indicatorChips.map((chip) => (
                  <span
                    key={chip.label}
                    className={`rounded-md border px-2 py-0.5 font-mono-code text-[11px] ${
                      chip.active
                        ? "border-blue-300 bg-blue-50 font-semibold text-blue-900 dark:border-blue-700 dark:bg-blue-950/70 dark:text-blue-200"
                        : "border-[var(--color-border)] bg-[var(--color-card)] text-[var(--color-muted-foreground)] opacity-75"
                    }`}
                  >
                    {chip.active ? "✓" : "–"} {chip.label}
                  </span>
                ))}
                {typeof indicators.agent_signal_score === "number" && (
                  <span className="rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-2 py-0.5 font-mono-code text-[11px] font-semibold tabular-nums">
                    Signal Score: {indicators.agent_signal_score}
                  </span>
                )}
              </div>

              <p className="mt-2 text-xs leading-relaxed text-[var(--color-muted-foreground)]">
                {system.classification_rationale}
              </p>

              {/* Crawler v2 Incremental Cache Fingerprinting Metadata */}
              {(system.evidence_hash || system.last_classified_at || system.missing_since) && (
                <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-[var(--color-border)] pt-2 font-mono-code text-[10px] tabular-nums text-[var(--color-muted-foreground)]">
                  {system.evidence_hash && (
                    <span
                      className="inline-flex items-center gap-1"
                      title={`SHA-256 evidence fingerprint: ${system.evidence_hash}`}
                    >
                      <Hash className="h-3 w-3" aria-hidden="true" />
                      evidence={system.evidence_hash.slice(0, 10)}
                    </span>
                  )}
                  {system.last_classified_at && (
                    <span>classified={formatTimestamp(system.last_classified_at)}</span>
                  )}
                  {system.missing_since && (
                    <span className="font-semibold text-amber-700 dark:text-amber-300">
                      missing_since={formatTimestamp(system.missing_since)}
                    </span>
                  )}
                </div>
              )}
            </div>
          </section>

          {/* ISO 42001 Ownership & Governance Controls */}
          <section className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="rounded-lg border border-[var(--color-border)] p-3">
              <div className="text-xs font-semibold uppercase text-[var(--color-muted-foreground)]">
                ISO 42001 Ownership &amp; Regulatory Scope
              </div>
              <dl className="mt-2 space-y-1.5 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--color-muted-foreground)]">Business Unit</dt>
                  <dd className="font-medium text-right">{system.business_unit}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--color-muted-foreground)]">Owner</dt>
                  <dd className="font-mono-code text-right break-all">
                    {system.owner_email || "Unassigned"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--color-muted-foreground)]">AI Lifecycle Role</dt>
                  <dd className="uppercase">{system.org_ai_role}</dd>
                </div>
                {system.eu_ai_act_category && (
                  <div className="flex justify-between gap-2">
                    <dt className="text-[var(--color-muted-foreground)]">EU AI Act</dt>
                    <dd className="font-semibold capitalize">
                      {system.eu_ai_act_category.replace(/_/g, " ")}
                    </dd>
                  </div>
                )}
                {system.data_classification && (
                  <div className="flex justify-between gap-2">
                    <dt className="text-[var(--color-muted-foreground)]">Data Class</dt>
                    <dd className="font-mono-code uppercase">
                      {system.data_classification.replace(/_/g, " ")}
                    </dd>
                  </div>
                )}
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--color-muted-foreground)]">PII Exposure</dt>
                  <dd
                    className={
                      system.pii_exposure
                        ? (system.guardrails_configured?.length ?? 0) > 0 &&
                          system.impact_assessment_status === "approved"
                          ? "font-semibold text-amber-700 dark:text-amber-300"
                          : "font-semibold text-red-700 dark:text-red-300"
                        : ""
                    }
                  >
                    {system.pii_exposure
                      ? (system.guardrails_configured?.length ?? 0) > 0 &&
                        system.impact_assessment_status === "approved"
                        ? "Yes — Guardrails & AIIA Declared"
                        : "Yes — Unguarded"
                      : "No"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--color-muted-foreground)]">Deployed</dt>
                  <dd className="font-mono-code tabular-nums">
                    {system.deployment_date || "Unknown"}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="rounded-lg border border-[var(--color-border)] p-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold uppercase text-[var(--color-muted-foreground)]">
                  AIMS Compliance Score
                </span>
                <CompliancePill score={system.compliance_score} />
              </div>
              <dl className="mt-2 space-y-1.5 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--color-muted-foreground)]">Model Supplier / Vendor</dt>
                  <dd className="font-medium text-right">{system.vendor_name || "Internal"}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--color-muted-foreground)]">Model Version</dt>
                  <dd className="font-mono-code">{system.model_version || "1.0.0"}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--color-muted-foreground)]">IAM Scope</dt>
                  <dd className="font-mono-code">{system.iam_permission_scope}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--color-muted-foreground)]">OTel Monitoring</dt>
                  <dd>{system.monitoring_enabled ? "Enabled" : "Disabled"}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--color-muted-foreground)]">AWS Sources</dt>
                  <dd>
                    <AwsProvenancePills
                      hasS3={system.s3_artifact_uris.length > 0}
                      hasSsm={Boolean(system.ssm_parameter_arn)}
                      hasCloudWatch={Boolean(system.cloudwatch_log_group)}
                    />
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-[var(--color-muted-foreground)]">Next Review</dt>
                  <dd className="font-mono-code tabular-nums">{system.next_review_due || "N/A"}</dd>
                </div>
              </dl>
            </div>
          </section>

          {/* Human Attestation / Risk Override */}
          <section className="rounded-lg border border-[var(--color-border)] bg-[var(--color-background)]/75 p-3.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold uppercase text-[var(--color-heading)]">
                <ShieldCheck className="h-3.5 w-3.5 text-[var(--color-primary)]" aria-hidden="true" />
                Human Attestation &amp; Risk Override
              </div>
              {system.confirmed_by ? (
                <span className="font-mono-code text-[10px] text-emerald-700 dark:text-emerald-300">
                  Attested by {system.confirmed_by}
                  {system.confirmed_at ? ` • ${formatTimestamp(system.confirmed_at)}` : ""}
                </span>
              ) : (
                <span className="font-mono-code text-[10px] text-[var(--color-muted-foreground)]">
                  AI-Suggested: {system.risk_tier_suggested || system.risk_tier} (unreviewed)
                </span>
              )}
            </div>

            {readOnly ? (
              <p className="mt-2.5 text-[11px] text-[var(--color-muted-foreground)]">
                View-Only mode is active. Sign in with an operator Bearer JWT token to submit or
                update human compliance attestations.
              </p>
            ) : (
              onAttestSystem && (
              <form
                className="mt-2.5 space-y-2.5"
                onSubmit={async (e) => {
                  e.preventDefault();
                  setAttesting(true);
                  setAttestError(null);
                  try {
                    await onAttestSystem(system.system_id, {
                      risk_tier_confirmed: attestRisk,
                      eu_ai_act_confirmed: attestEu,
                      attestation_notes: attestNotes,
                    });
                  } catch (err) {
                    setAttestError(
                      err instanceof Error ? err.message : "Unable to save attestation"
                    );
                  } finally {
                    setAttesting(false);
                  }
                }}
              >
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <label className="flex flex-col gap-1">
                    <span className="text-[11px] font-medium text-[var(--color-muted-foreground)]">
                      Confirmed Risk Tier
                    </span>
                    <select
                      value={attestRisk}
                      onChange={(e) =>
                        setAttestRisk(
                          e.target.value as "low" | "medium" | "high" | "prohibited"
                        )
                      }
                      className="rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-2 py-1.5 text-xs font-medium"
                    >
                      <option value="low">Low</option>
                      <option value="medium">Medium</option>
                      <option value="high">High</option>
                      <option value="prohibited">Prohibited</option>
                    </select>
                  </label>
                  <label className="flex flex-col gap-1">
                    <span className="text-[11px] font-medium text-[var(--color-muted-foreground)]">
                      Confirmed EU AI Act Category
                    </span>
                    <select
                      value={attestEu}
                      onChange={(e) =>
                        setAttestEu(
                          e.target.value as
                            | "minimal_risk"
                            | "limited_risk"
                            | "high_risk"
                            | "unacceptable"
                        )
                      }
                      className="rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-2 py-1.5 text-xs font-medium"
                    >
                      <option value="minimal_risk">Minimal Risk</option>
                      <option value="limited_risk">Limited Risk</option>
                      <option value="high_risk">High Risk (Annex III)</option>
                      <option value="unacceptable">Unacceptable (Art. 5)</option>
                    </select>
                  </label>
                </div>
                <label className="flex flex-col gap-1">
                  <span className="text-[11px] font-medium text-[var(--color-muted-foreground)]">
                    Attestation Rationale / Audit Notes
                  </span>
                  <textarea
                    rows={2}
                    value={attestNotes}
                    onChange={(e) => setAttestNotes(e.target.value)}
                    placeholder="Document legal/compliance rationale (e.g., Annex III 5(b) fraud carve-out verified)..."
                    className="w-full rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-2.5 py-1.5 text-xs"
                  />
                </label>
                {attestError && (
                  <p role="alert" className="text-[11px] font-medium text-red-700 dark:text-red-300">
                    {attestError}
                  </p>
                )}
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] text-[var(--color-muted-foreground)]">
                    Preserved across future AWS re-crawls and logged to audit history.
                  </span>
                  <button
                    type="submit"
                    disabled={attesting}
                    className="cursor-pointer rounded-md bg-[var(--color-primary)] px-3 py-1.5 text-xs font-semibold text-white transition-opacity hover:opacity-95 disabled:opacity-50"
                  >
                    {attesting ? "Saving..." : "Save Attestation"}
                  </button>
                </div>
              </form>
              )
            )}
          </section>

          {/* Guardrails Configured */}
          <section className="rounded-lg border border-[var(--color-border)] bg-[var(--color-background)]/60 p-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold uppercase text-[var(--color-muted-foreground)]">
                <Shield className="h-3.5 w-3.5 text-[var(--color-primary)]" aria-hidden="true" />
                Configured Runtime Guardrails ({guardrails.length})
              </div>
              {guardrails.length === 0 &&
                (system.risk_tier === "high" || system.risk_tier === "prohibited") && (
                  <span className="font-semibold text-red-700 dark:text-red-300">
                    Action Required
                  </span>
                )}
            </div>
            {guardrails.length === 0 ? (
              <p className="mt-1.5 text-[var(--color-muted-foreground)]">
                No runtime guardrails declared in S3 manifest or SSM policy parameters.
              </p>
            ) : (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {guardrails.map((gr) => (
                  <span
                    key={gr}
                    className="inline-flex items-center gap-1 rounded-md border border-emerald-300 bg-emerald-50/80 px-2 py-0.5 font-mono-code text-[11px] font-medium text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200"
                  >
                    <ShieldCheck className="h-3 w-3 shrink-0" aria-hidden="true" />
                    {gr}
                  </span>
                ))}
              </div>
            )}
          </section>

          {system.human_oversight_mechanism && (
            <section className="rounded-lg border border-[var(--color-border)] bg-[var(--color-background)]/60 p-3 text-xs">
              <div className="font-semibold uppercase text-[var(--color-muted-foreground)]">
                Human Oversight Mechanism (Governance Control)
              </div>
              <p className="mt-1 leading-relaxed">{system.human_oversight_mechanism}</p>
            </section>
          )}

          {/* ISO/IEC 42001 Annex A Control Matrix */}
          {controlsEntries.length > 0 && (
            <section>
              <div className="flex items-center justify-between gap-2">
                <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[var(--color-muted-foreground)]">
                  <ShieldCheck className="h-3.5 w-3.5 text-[var(--color-primary)]" aria-hidden="true" />
                  ISO/IEC 42001 Automated Evidence Signals
                </h3>
                <span className="font-mono-code text-xs font-semibold tabular-nums text-[var(--color-heading)]">
                  {controlsPassed} / {controlsEntries.length} Passing
                </span>
              </div>
              <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
                {controlsEntries.map(([controlId, entry]) => {
                  const st = (entry.status || "").toLowerCase();
                  const isPass = st === "pass" || st === "compliant";
                  const isWarn = st === "partial" || st === "in_progress" || st === "warning";
                  const borderClass = isPass
                    ? "border-emerald-200 bg-emerald-50/50 dark:border-emerald-800/80 dark:bg-emerald-950/30"
                    : isWarn
                      ? "border-amber-200 bg-amber-50/60 dark:border-amber-800/80 dark:bg-amber-950/30"
                      : "border-red-200 bg-red-50/60 dark:border-red-900/80 dark:bg-red-950/35";
                  const StatusIcon = isPass ? CheckCircle2 : isWarn ? AlertTriangle : XCircle;
                  const statusTone = isPass
                    ? "text-emerald-700 dark:text-emerald-300"
                    : isWarn
                      ? "text-amber-700 dark:text-amber-300"
                      : "text-red-700 dark:text-red-300";

                  return (
                    <div
                      key={controlId}
                      className={`rounded-lg border p-2.5 text-xs ${borderClass}`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono-code font-bold text-[var(--color-heading)]">
                          {controlId}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 font-mono-code text-[10px] font-bold uppercase ${statusTone}`}
                        >
                          <StatusIcon className="h-3 w-3 shrink-0" aria-hidden="true" />
                          {st.replace(/_/g, " ") || "unknown"}
                        </span>
                      </div>
                      <div className="mt-0.5 font-semibold text-[var(--color-foreground)]">
                        {entry.name}
                      </div>
                      <p className="mt-1 text-[11px] leading-snug text-[var(--color-muted-foreground)]">
                        {entry.evidence}
                      </p>
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          {/* Best-Fit Model Recommendation */}
          <section className="rounded-lg border border-amber-300 bg-amber-50/70 p-3.5 dark:border-amber-700/80 dark:bg-amber-950/35">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-bold uppercase text-amber-900 dark:text-amber-200">
                <Sparkles className="h-4 w-4" aria-hidden="true" />
                Best-Fit Model Recommendation
              </div>
              <span className="font-mono-code text-xs font-bold tabular-nums text-emerald-700 dark:text-emerald-300">
                {system.estimated_cost_savings_pct > 0
                  ? `Est. -${system.estimated_cost_savings_pct}% cost`
                  : "Optimal Fit"}
              </span>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-2 font-mono-code text-xs">
              <span className="rounded bg-white/85 px-2 py-0.5 text-slate-900 dark:bg-slate-900 dark:text-slate-100">
                Current: {system.current_model}
              </span>
              <span aria-hidden="true">→</span>
              <span className="rounded bg-emerald-100 px-2 py-0.5 font-semibold text-emerald-900 dark:bg-emerald-900/70 dark:text-emerald-200">
                Recommended: {system.recommended_model}
              </span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
              {system.recommendation_rationale}
            </p>
          </section>

          {/* Compliance Gaps */}
          <section>
            <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[var(--color-muted-foreground)]">
              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              ISO/IEC 42001 Compliance Gaps ({system.compliance_gaps.length})
            </h3>
            {system.compliance_gaps.length === 0 ? (
              <div className="mt-2 flex items-center gap-2 rounded-lg border border-emerald-300 bg-emerald-50 p-3 text-xs text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200">
                <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                No automated technical/metadata evidence gaps flagged. Organizational controls require human audit.
              </div>
            ) : (
              <div className="mt-2 space-y-2">
                {system.compliance_gaps.map((g, i) => (
                  <div
                    key={`${g.clause}-${i}`}
                    className="rounded-lg border border-red-200 bg-red-50/60 p-3 text-xs dark:border-red-900/80 dark:bg-red-950/30"
                  >
                    <div className="flex items-center justify-between font-semibold">
                      <span className="font-mono-code">{g.clause}</span>
                      <span className="uppercase text-red-700 dark:text-red-300">{g.severity}</span>
                    </div>
                    <p className="mt-1 font-medium">{g.gap}</p>
                    <p className="mt-1 text-[var(--color-muted-foreground)]">
                      Remediation: {g.remediation}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Live Recent OTel Telemetry for this System */}
          <section className="rounded-lg border border-[var(--color-border)] p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold uppercase text-[var(--color-muted-foreground)]">
                <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                Recent OTel Telemetry ({recentTelemetry.length} spans)
              </div>
              {recentTelemetry.length > 0 && (
                <div className="font-mono-code text-[11px] tabular-nums text-[var(--color-muted-foreground)]">
                  Cost: ${telemetryTotalCost.toFixed(5)} • Anomalies: {telemetryAnomalies}
                </div>
              )}
            </div>
            {telemetryLoading ? (
              <div className="mt-2 h-12 animate-pulse rounded bg-[var(--color-muted)]/60" />
            ) : recentTelemetry.length === 0 ? (
              <p className="mt-2 text-xs text-[var(--color-muted-foreground)]">
                No OpenTelemetry spans linked to this system yet. Run{" "}
                <strong>Sync OTel Traces</strong> to ingest trace spans.
              </p>
            ) : (
              <div className="mt-2 space-y-1.5">
                {recentTelemetry.slice(0, 5).map((sp) => (
                  <div
                    key={sp.span_id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded bg-[var(--color-background)] px-2.5 py-1.5 font-mono-code text-[11px]"
                  >
                    <span className="font-semibold">
                      {sp.operation_name}
                      {sp.tool_name ? ` (${sp.tool_name})` : ""}
                    </span>
                    <div className="flex items-center gap-2 tabular-nums">
                      {typeof sp.ttft_ms === "number" && sp.ttft_ms > 0 && (
                        <span className="text-[var(--color-muted-foreground)]">
                          TTFT {sp.ttft_ms.toFixed(0)}ms
                        </span>
                      )}
                      <AnomalyBadge flag={sp.behavior_anomaly_flag} />
                      <span>{sp.duration_ms.toFixed(0)} ms</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Tools & Data Provenance */}
          <section className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="rounded-lg border border-[var(--color-border)] p-3">
              <div className="flex items-center gap-1.5 text-xs font-semibold uppercase text-[var(--color-muted-foreground)]">
                <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
                Connected Tools ({system.tools_connected.length})
              </div>
              {system.tools_connected.length === 0 ? (
                <p className="mt-2 text-xs text-[var(--color-muted-foreground)]">
                  None (stateless)
                </p>
              ) : (
                <ul className="mt-2 space-y-1 font-mono-code text-xs">
                  {system.tools_connected.map((t) => (
                    <li key={t} className="rounded bg-[var(--color-muted)] px-2 py-1">
                      {t}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="rounded-lg border border-[var(--color-border)] p-3">
              <div className="flex items-center gap-1.5 text-xs font-semibold uppercase text-[var(--color-muted-foreground)]">
                <Database className="h-3.5 w-3.5" aria-hidden="true" />
                Data Provenance &amp; Lineage
              </div>
              {system.data_sources.length === 0 ? (
                <p className="mt-2 text-xs text-[var(--color-muted-foreground)]">
                  No data sources declared
                </p>
              ) : (
                <ul className="mt-2 space-y-1 font-mono-code text-[11px] break-all">
                  {system.data_sources.map((d) => (
                    <li key={d} className="rounded bg-[var(--color-muted)] px-2 py-1">
                      {d}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>

          {/* Live AWS SSM, CloudWatch, Resource ARNs & S3 Artifacts */}
          <section className="rounded-lg border border-[var(--color-border)] p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold uppercase text-[var(--color-muted-foreground)]">
                <Cloud className="h-3.5 w-3.5" aria-hidden="true" />
                Live AWS Provenance &amp; S3 Artifacts ({system.s3_artifact_uris.length})
              </div>
              {hiddenArtifactCount > 0 && (
                <button
                  type="button"
                  onClick={() => setShowAllArtifacts((v) => !v)}
                  className="inline-flex cursor-pointer items-center gap-1 text-xs font-semibold text-[var(--color-primary)] hover:underline"
                >
                  {showAllArtifacts ? (
                    <>
                      Show less <ChevronUp className="h-3 w-3" aria-hidden="true" />
                    </>
                  ) : (
                    <>
                      +{hiddenArtifactCount} more{" "}
                      <ChevronDown className="h-3 w-3" aria-hidden="true" />
                    </>
                  )}
                </button>
              )}
            </div>

            {(system.ssm_parameter_arn || system.cloudwatch_log_group) && (
              <div className="mt-2.5 grid grid-cols-1 gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-background)]/70 p-2.5 text-[11px]">
                <div className="flex items-start gap-2">
                  <Settings2
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--color-primary)]"
                    aria-hidden="true"
                  />
                  <div className="min-w-0">
                    <div className="font-semibold text-[var(--color-heading)]">
                      SSM Parameter Store ARN
                    </div>
                    <div className="font-mono-code break-all text-[var(--color-muted-foreground)]">
                      {system.ssm_parameter_arn || "Not synced"}
                    </div>
                  </div>
                </div>
                <div className="flex items-start gap-2 border-t border-[var(--color-border)] pt-2">
                  <Radio
                    className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--color-accent)]"
                    aria-hidden="true"
                  />
                  <div className="min-w-0">
                    <div className="font-semibold text-[var(--color-heading)]">
                      CloudWatch Log Group
                    </div>
                    <div className="font-mono-code break-all text-[var(--color-muted-foreground)]">
                      {system.cloudwatch_log_group || "Not active"}
                      {system.last_cloudwatch_event_at && (
                        <span className="ml-2 text-[var(--color-foreground)]">
                          (Last event: {formatTimestamp(system.last_cloudwatch_event_at)})
                        </span>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            )}

            <div className="mt-2 space-y-1 font-mono-code text-[11px] break-all text-[var(--color-muted-foreground)]">
              {system.aws_resource_arns.map((arn) => (
                <div key={arn} className="text-[var(--color-foreground)]">
                  {arn}
                </div>
              ))}
              {visibleArtifacts.map((uri) => (
                <div key={uri}>{uri}</div>
              ))}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
