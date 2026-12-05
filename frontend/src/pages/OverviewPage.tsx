import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Bot,
  Cloud,
  CloudOff,
  Database,
  DollarSign,
  Gauge,
  GitCompareArrows,
  Radar,
  Radio,
  RefreshCw,
  Scale,
  Settings2,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useMemo } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { AnomalyBadge, CompliancePill, EuAiActBadge } from "../components/Badges";
import {
  CHART_AXIS_TICK,
  CHART_CURSOR,
  ChartEmptyState,
  ChartTooltip,
  DashboardSkeleton,
} from "../components/ChartHelpers";
import { EventBridgeFeed, type TestEventPreset } from "../components/EventBridgeFeed";
import { DetectionQualityPanel } from "../components/DetectionQualityPanel";
import { LiveAgentsCard } from "../components/LiveAgentsCard";
import type {
  DetectionQualityResponse,
  GovernanceEvent,
  OverviewResponse,
  RegistryFilterPreset,
  RegistrySystem,
  TabId,
} from "../types";

interface OverviewPageProps {
  data: OverviewResponse | null;
  systems: RegistrySystem[];
  events: GovernanceEvent[];
  detectionQuality?: DetectionQualityResponse | null;
  awsRegion: string;
  loading: boolean;
  databaseConnected: boolean;
  busyAction: string;
  readOnly?: boolean;
  onSelectTraceAgent: (agentName: string) => void;
  onNavigateTab: (tab: TabId) => void;
  onNavigateRegistryWithFilter: (preset: Omit<RegistryFilterPreset, "token">) => void;
  onInspectSystem: (system: RegistrySystem) => void;
  onRunAction: (kind: "seed" | "crawl" | "observe") => void;
  onTriggerTestEvent: (preset: TestEventPreset) => void;
}

const RISK_BAR_COLORS: Record<string, string> = {
  low: "var(--chart-risk-low)",
  medium: "var(--chart-risk-medium)",
  high: "var(--chart-risk-high)",
  prohibited: "var(--chart-risk-prohibited)",
};

export function OverviewPage({
  data,
  systems,
  events,
  detectionQuality = null,
  awsRegion,
  loading,
  databaseConnected,
  busyAction,
  readOnly = false,
  onSelectTraceAgent,
  onNavigateTab,
  onNavigateRegistryWithFilter,
  onInspectSystem,
  onRunAction,
  onTriggerTestEvent,
}: OverviewPageProps) {
  const activeSystems = useMemo(
    () =>
      systems.filter(
        (s) => s.lifecycle_status !== "missing_in_aws" && s.discovery_source !== "self_dogfood"
      ),
    [systems]
  );

  const serviceFootprint = useMemo(() => {
    const map = new Map<string, { service: string; agents: number; nonAgents: number }>();
    for (const s of activeSystems) {
      const key = s.aws_service || "unknown";
      const cur = map.get(key) || { service: key, agents: 0, nonAgents: 0 };
      if (s.is_agent) cur.agents += 1;
      else cur.nonAgents += 1;
      map.set(key, cur);
    }
    return Array.from(map.values()).sort(
      (a, b) => b.agents + b.nonAgents - (a.agents + a.nonAgents)
    );
  }, [activeSystems]);

  const governancePosture = useMemo(() => {
    const aiia = { approved: 0, in_progress: 0, not_started: 0 };
    let piiCount = 0;
    let s3Count = 0;
    let ssmCount = 0;
    let cwCount = 0;
    let driftCount = 0;
    let selfDogfoodCount = 0;
    let missingInAwsCount = 0;
    const euCounts = new Map<string, number>();

    for (const s of systems) {
      if (s.discovery_source === "self_dogfood") selfDogfoodCount += 1;
      if (s.lifecycle_status === "missing_in_aws" || Boolean(s.missing_since)) {
        missingInAwsCount += 1;
      }
    }

    for (const s of activeSystems) {
      const st = (s.impact_assessment_status || "not_started").toLowerCase();
      if (st === "approved") aiia.approved += 1;
      else if (st === "in_progress") aiia.in_progress += 1;
      else aiia.not_started += 1;

      if (s.pii_exposure) piiCount += 1;
      if (s.s3_artifact_uris.length > 0) s3Count += 1;
      if (s.ssm_parameter_arn) ssmCount += 1;
      if (s.cloudwatch_log_group) cwCount += 1;
      if (s.config_drift_detected) driftCount += 1;
      if (s.eu_ai_act_category) {
        euCounts.set(s.eu_ai_act_category, (euCounts.get(s.eu_ai_act_category) || 0) + 1);
      }
    }

    const lowestCompliance = [...activeSystems]
      .sort((a, b) => a.compliance_score - b.compliance_score)
      .slice(0, 3);

    const derivedEuBreakdown = Array.from(euCounts.entries())
      .map(([category, count]) => ({ category, count }))
      .sort((a, b) => b.count - a.count);

    return {
      aiia,
      piiCount,
      s3Count,
      ssmCount,
      cwCount,
      driftCount,
      selfDogfoodCount,
      missingInAwsCount,
      lowestCompliance,
      derivedEuBreakdown,
    };
  }, [systems, activeSystems]);

  if (loading && !data) {
    return <DashboardSkeleton />;
  }

  if (!data || data.kpis.total_systems === 0) {
    return (
      <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-8 text-center shadow-xs">
        <Bot
          className="mx-auto h-10 w-10 text-[var(--color-primary)] opacity-80"
          aria-hidden="true"
        />
        <h3 className="mt-3 text-base font-bold text-[var(--color-heading)]">
          No AI Systems Discovered Yet
        </h3>
        <p className="mx-auto mt-1.5 max-w-lg text-xs leading-relaxed text-[var(--color-muted-foreground)]">
          {databaseConnected
            ? "PostgreSQL 19 is online. Seed the AWS AI estate and run the Discovery Crawler Agent to populate your ISO/IEC 42001 registry, OpenTelemetry behavioral traces, and Gemini model-fit recommendations."
            : "Connect PostgreSQL 19 via DATABASE_URL in .env, then run the AWS Discovery Crawl and OTel Observability sync to populate this executive view."}
        </p>
        {databaseConnected && !readOnly && (
          <div className="mt-4 flex flex-wrap items-center justify-center gap-2.5">
            <button
              type="button"
              disabled={Boolean(busyAction)}
              onClick={() => onRunAction("seed")}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-3.5 py-2 text-xs font-semibold hover:bg-[var(--color-muted)] disabled:opacity-50"
            >
              <Database className="h-3.5 w-3.5" aria-hidden="true" />
              1. Seed AWS Estate
            </button>
            <button
              type="button"
              disabled={Boolean(busyAction)}
              onClick={() => onRunAction("crawl")}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-[var(--color-primary)] px-3.5 py-2 text-xs font-semibold text-white hover:opacity-95 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${busyAction === "crawl" ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              2. Run AWS Crawl
            </button>
            <button
              type="button"
              disabled={Boolean(busyAction)}
              onClick={() => onRunAction("observe")}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-[var(--color-accent)] px-3.5 py-2 text-xs font-semibold text-white hover:opacity-95 disabled:opacity-50"
            >
              <Activity className="h-3.5 w-3.5" aria-hidden="true" />
              3. Sync OTel Traces
            </button>
          </div>
        )}
      </div>
    );
  }

  const { kpis, business_units, risk_breakdown, recent_anomalies } = data;
  const gov = data.governance_metrics;
  const auditPerf = data.audit_performance;
  const finops = data.finops;
  const scopeCount = data.scope?.active_discovered_count ?? activeSystems.length;
  const activeAgentsCount = activeSystems.filter((s) => s.is_agent).length;
  const activeNonAgentsCount = Math.max(0, activeSystems.length - activeAgentsCount);
  const ssmSyncedCount = kpis.ssm_synced_count ?? governancePosture.ssmCount;
  const cloudwatchActiveCount = kpis.cloudwatch_active_count ?? governancePosture.cwCount;
  const configDriftCount = kpis.config_drift_count ?? governancePosture.driftCount;
  const selfDogfoodCount =
    data.scope?.excluded_counts.self_dogfood ??
    kpis.self_dogfood_count ??
    governancePosture.selfDogfoodCount;
  const missingInAwsCount =
    data.scope?.excluded_counts.missing_in_aws ??
    kpis.missing_in_aws_count ??
    governancePosture.missingInAwsCount;
  const euBreakdown =
    data.eu_ai_act_breakdown && data.eu_ai_act_breakdown.length > 0
      ? data.eu_ai_act_breakdown
      : governancePosture.derivedEuBreakdown;

  const annexA = gov?.annex_a_evidence_coverage;
  const findings = gov?.findings_by_severity;
  const critHighCount = (findings?.critical ?? 0) + (findings?.high ?? 0);
  const latestCrawlMs = auditPerf?.crawl_performance.latest_crawl_duration_ms ?? null;
  const latestCrawlFormatted =
    latestCrawlMs === null
      ? "—"
      : latestCrawlMs >= 1000
        ? `${(latestCrawlMs / 1000).toFixed(2)}s`
        : `${latestCrawlMs.toFixed(0)}ms`;

  const cards: {
    label: string;
    value: string;
    sub: string;
    icon: typeof Bot;
    accent: string;
    targetTab: TabId;
  }[] = [
    {
      label: "Active Discovered Systems",
      value: String(scopeCount),
      sub: `${activeAgentsCount} Agents • ${activeNonAgentsCount} Non-Agents (${selfDogfoodCount} self-dogfood${missingInAwsCount > 0 ? `, ${missingInAwsCount} missing in AWS` : ""} excl.)`,
      icon: Bot,
      accent: "text-[var(--color-primary)]",
      targetTab: "registry",
    },
    {
      label: "Annex A Evidence Pass Rate",
      value: annexA ? `${annexA.pass_rate_pct}%` : "—",
      sub: annexA
        ? `${annexA.passing}/${annexA.total} passing${annexA.partial > 0 ? ` • ${annexA.partial} partial` : ""} • ${annexA.failing} failing`
        : `${kpis.missing_impact_assessment_count} pending AIIA review`,
      icon: ShieldCheck,
      accent:
        (annexA?.pass_rate_pct ?? 0) >= 80
          ? "text-emerald-600 dark:text-emerald-400"
          : "text-amber-600 dark:text-amber-400",
      targetTab: "registry",
    },
    {
      label: "Critical & High Findings",
      value: String(critHighCount),
      sub: findings
        ? `${findings.critical} critical (${findings.systems_with_critical_findings} systems) • ${findings.high} high`
        : `${kpis.high_risk_count} high-risk workloads`,
      icon: AlertTriangle,
      accent:
        critHighCount > 0
          ? "text-[var(--color-destructive)]"
          : "text-emerald-600 dark:text-emerald-400",
      targetTab: "registry",
    },
    {
      label: "Observed Spend & Savings",
      value: `$${(finops?.observed_total_cost_usd ?? kpis.total_telemetry_cost_usd).toFixed(4)}`,
      sub: finops
        ? `Save $${finops.observed_savings_on_recorded_spend_usd.toFixed(4)} (${finops.spend_weighted_savings_pct}%) • ${finops.observed_trace_count} traces`
        : `${kpis.total_spans} OTel spans recorded`,
      icon: DollarSign,
      accent: "text-emerald-600 dark:text-emerald-400",
      targetTab: "recommendations",
    },
    {
      label: "Latest Audit Duration",
      value: latestCrawlFormatted,
      sub: auditPerf
        ? `${auditPerf.crawl_performance.latest_run_type ?? "none"} • ${auditPerf.crawl_efficiency.cache_hit_rate_pct}% cache • ${auditPerf.crawl_efficiency.gemini_calls_made} Gemini calls`
        : "Run crawl to record latency",
      icon: Gauge,
      accent: "text-[var(--color-accent)]",
      targetTab: "observability",
    },
  ];

  const readinessItems = gov
    ? [
        { label: "Assigned Owner", data: gov.governance_readiness_counts.assigned_owner },
        { label: "Approved AIIA", data: gov.governance_readiness_counts.approved_aiia },
        { label: "Human Oversight", data: gov.governance_readiness_counts.human_oversight },
        { label: "Runtime Guardrails", data: gov.governance_readiness_counts.runtime_guardrails },
        { label: "Monitoring Active", data: gov.governance_readiness_counts.monitoring_active },
      ]
    : [];

  const maxServiceTotal = Math.max(
    1,
    ...serviceFootprint.map((s) => s.agents + s.nonAgents)
  );

  return (
    <div className="space-y-5">
      {/* KPI Cards (5 Verifiable Executive Metrics) */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <button
              key={c.label}
              type="button"
              onClick={() => onNavigateTab(c.targetTab)}
              className="group cursor-pointer rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 text-left shadow-xs transition-colors hover:border-[var(--color-primary)] focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wide text-[var(--color-muted-foreground)]">
                  {c.label}
                </span>
                <div className="flex items-center gap-1">
                  <Icon className={`h-4 w-4 ${c.accent}`} aria-hidden="true" />
                  <ArrowUpRight
                    className="h-3.5 w-3.5 text-[var(--color-muted-foreground)] opacity-0 transition-opacity group-hover:opacity-100"
                    aria-hidden="true"
                  />
                </div>
              </div>
              <div className="mt-2 font-mono-code text-2xl font-bold tabular-nums text-[var(--color-heading)]">
                {c.value}
              </div>
              <div className="mt-1 text-xs text-[var(--color-muted-foreground)]">{c.sub}</div>
            </button>
          );
        })}
      </div>

      {/* Live Agents Card (real-time & behavioral agents discovered across AWS) */}
      <LiveAgentsCard systems={activeSystems} onInspectSystem={onInspectSystem} />

      {/* A3 Governance Readiness Strip (5 exact X/N controls) + A2 Manifest vs Wild Discovery Pill */}
      {gov && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] px-4 py-2.5 shadow-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wide text-[var(--color-muted-foreground)]">
              Governance Readiness:
            </span>
            {readinessItems.map((item) => (
              <span
                key={item.label}
                className="inline-flex items-center gap-1.5 rounded-full border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-0.5 text-xs"
              >
                <span className="text-[var(--color-muted-foreground)]">{item.label}</span>
                <span className="font-mono-code font-bold tabular-nums text-[var(--color-heading)]">
                  {item.data.met}/{item.data.total}
                </span>
              </span>
            ))}
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--color-primary)]/30 bg-[var(--color-primary)]/10 px-2.5 py-0.5 text-xs font-semibold text-[var(--color-primary)]">
            Manifest: {gov.discovery_channel_coverage.manifest_registered} • Wild Shadow:{" "}
            {gov.discovery_channel_coverage.wild_discovered} (
            {gov.discovery_channel_coverage.manifest_registration_rate_pct}% registered)
          </span>
        </div>
      )}

      {/* Live AWS S3 / SSM / CloudWatch Coverage, Config Drift & Lifecycle Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
        <button
          type="button"
          onClick={() => onNavigateRegistryWithFilter({ provenance: "s3" })}
          className="flex cursor-pointer items-center justify-between rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] px-3.5 py-2.5 text-left shadow-xs transition-colors hover:border-[var(--color-primary)] focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
        >
          <div className="flex items-center gap-2">
            <Database className="h-4 w-4 shrink-0 text-[var(--color-primary)]" aria-hidden="true" />
            <div>
              <div className="text-[10px] font-semibold uppercase text-[var(--color-muted-foreground)]">
                S3 Estate
              </div>
              <div className="text-[11px] text-[var(--color-muted-foreground)]">Artifacts</div>
            </div>
          </div>
          <span className="font-mono-code text-sm font-bold tabular-nums text-[var(--color-heading)]">
            {governancePosture.s3Count}/{scopeCount}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onNavigateRegistryWithFilter({ provenance: "ssm" })}
          className="flex cursor-pointer items-center justify-between rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] px-3.5 py-2.5 text-left shadow-xs transition-colors hover:border-[var(--color-primary)] focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
        >
          <div className="flex items-center gap-2">
            <Settings2 className="h-4 w-4 shrink-0 text-[var(--color-primary)]" aria-hidden="true" />
            <div>
              <div className="text-[10px] font-semibold uppercase text-[var(--color-muted-foreground)]">
                SSM Store
              </div>
              <div className="text-[11px] text-[var(--color-muted-foreground)]">Config</div>
            </div>
          </div>
          <span className="font-mono-code text-sm font-bold tabular-nums text-[var(--color-heading)]">
            {ssmSyncedCount}/{scopeCount}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onNavigateRegistryWithFilter({ provenance: "cloudwatch" })}
          className="flex cursor-pointer items-center justify-between rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] px-3.5 py-2.5 text-left shadow-xs transition-colors hover:border-[var(--color-primary)] focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
        >
          <div className="flex items-center gap-2">
            <Radio className="h-4 w-4 shrink-0 text-[var(--color-accent)]" aria-hidden="true" />
            <div>
              <div className="text-[10px] font-semibold uppercase text-[var(--color-muted-foreground)]">
                CloudWatch
              </div>
              <div className="text-[11px] text-[var(--color-muted-foreground)]">Log Groups</div>
            </div>
          </div>
          <span className="font-mono-code text-sm font-bold tabular-nums text-[var(--color-heading)]">
            {cloudwatchActiveCount}/{scopeCount}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onNavigateRegistryWithFilter({ discoverySource: "self_dogfood" })}
          className="flex cursor-pointer items-center justify-between rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] px-3.5 py-2.5 text-left shadow-xs transition-colors hover:border-[var(--color-primary)] focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
        >
          <div className="flex items-center gap-2">
            <Radar className="h-4 w-4 shrink-0 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
            <div>
              <div className="text-[10px] font-semibold uppercase text-[var(--color-muted-foreground)]">
                Self-Dogfood
              </div>
              <div className="text-[11px] text-[var(--color-muted-foreground)]">TruvanAI</div>
            </div>
          </div>
          <span className="font-mono-code text-sm font-bold tabular-nums text-[var(--color-heading)]">
            {selfDogfoodCount}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onNavigateRegistryWithFilter({ drift: "drifted" })}
          className={`flex cursor-pointer items-center justify-between rounded-xl border px-3.5 py-2.5 text-left shadow-xs transition-colors focus-visible:outline-2 focus-visible:outline-[var(--color-primary)] ${
            configDriftCount > 0
              ? "border-rose-400 bg-rose-50/70 hover:bg-rose-50 dark:border-rose-700 dark:bg-rose-950/40 dark:hover:bg-rose-950/60"
              : "border-[var(--color-border)] bg-[var(--color-card)] hover:border-[var(--color-primary)]"
          }`}
        >
          <div className="flex items-center gap-2">
            <GitCompareArrows
              className={`h-4 w-4 shrink-0 ${
                configDriftCount > 0
                  ? "text-rose-700 dark:text-rose-300"
                  : "text-emerald-600 dark:text-emerald-400"
              }`}
              aria-hidden="true"
            />
            <div>
              <div className="text-[10px] font-semibold uppercase text-[var(--color-muted-foreground)]">
                Config Drift
              </div>
              <div className="text-[11px] text-[var(--color-muted-foreground)]">
                {configDriftCount > 0 ? "Inspect" : "In Sync"}
              </div>
            </div>
          </div>
          <span
            className={`font-mono-code text-sm font-bold tabular-nums ${
              configDriftCount > 0
                ? "text-rose-700 dark:text-rose-300"
                : "text-emerald-600 dark:text-emerald-400"
            }`}
          >
            {configDriftCount}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onNavigateRegistryWithFilter({ lifecycle: "missing_in_aws" })}
          className={`flex cursor-pointer items-center justify-between rounded-xl border px-3.5 py-2.5 text-left shadow-xs transition-colors focus-visible:outline-2 focus-visible:outline-[var(--color-primary)] ${
            missingInAwsCount > 0
              ? "border-amber-400 bg-amber-50/70 hover:bg-amber-50 dark:border-amber-700 dark:bg-amber-950/40 dark:hover:bg-amber-950/60"
              : "border-[var(--color-border)] bg-[var(--color-card)] hover:border-[var(--color-primary)]"
          }`}
        >
          <div className="flex items-center gap-2">
            <CloudOff
              className={`h-4 w-4 shrink-0 ${
                missingInAwsCount > 0
                  ? "text-amber-700 dark:text-amber-300"
                  : "text-emerald-600 dark:text-emerald-400"
              }`}
              aria-hidden="true"
            />
            <div>
              <div className="text-[10px] font-semibold uppercase text-[var(--color-muted-foreground)]">
                Missing AWS
              </div>
              <div className="text-[11px] text-[var(--color-muted-foreground)]">
                {missingInAwsCount > 0 ? "Decomm." : "All Live"}
              </div>
            </div>
          </div>
          <span
            className={`font-mono-code text-sm font-bold tabular-nums ${
              missingInAwsCount > 0
                ? "text-amber-700 dark:text-amber-300"
                : "text-emerald-600 dark:text-emerald-400"
            }`}
          >
            {missingInAwsCount}
          </span>
        </button>
      </div>

      {/* Primary Charts */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div
          className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs lg:col-span-2"
          aria-label="Bar chart showing Agentic vs Non-Agentic AI adoption by Business Unit"
        >
          <h3 className="text-sm font-bold text-[var(--color-heading)]">
            AI Adoption by Business Unit (Agents vs. Non-Agents)
          </h3>
          <p className="text-xs text-[var(--color-muted-foreground)]">
            Discovered AWS workloads grouped by organizational accountability (ISO 42001 Clause 5.3)
          </p>
          <div
            className="mt-3 w-full"
            style={{ height: business_units.length === 0 ? 256 : Math.max(256, business_units.length * 36) }}
          >
            {business_units.length === 0 ? (
              <ChartEmptyState message="No business unit breakdown available yet." />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={business_units}
                  layout="vertical"
                  margin={{ top: 8, right: 20, left: 8, bottom: 8 }}
                >
                  <CartesianGrid
                    strokeDasharray="3 3"
                    stroke="var(--chart-grid)"
                    opacity={0.45}
                  />
                  <XAxis
                    type="number"
                    allowDecimals={false}
                    tick={CHART_AXIS_TICK}
                    stroke="var(--chart-grid)"
                  />
                  <YAxis
                    type="category"
                    dataKey="business_unit"
                    width={175}
                    tick={CHART_AXIS_TICK}
                    stroke="var(--chart-grid)"
                    interval={0}
                  />
                  <Tooltip content={<ChartTooltip />} cursor={CHART_CURSOR} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar
                    dataKey="agents"
                    name="Agentic AI"
                    stackId="a"
                    barSize={18}
                    fill="var(--chart-agent)"
                    radius={[0, 0, 0, 0]}
                  />
                  <Bar
                    dataKey="non_agents"
                    name="Non-Agentic AI"
                    stackId="a"
                    barSize={18}
                    fill="var(--chart-non-agent)"
                    radius={[0, 4, 4, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div
          className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs"
          aria-label="Bar chart showing ISO 42001 risk tier distribution"
        >
          <h3 className="text-sm font-bold text-[var(--color-heading)]">
            ISO 42001 Risk Tier Profile
          </h3>
          <p className="text-xs text-[var(--color-muted-foreground)]">
            Impact &amp; autonomy risk classification across the fleet
          </p>
          <div className="mt-3 h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={risk_breakdown}
                margin={{ top: 8, right: 12, left: -20, bottom: 8 }}
              >
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="var(--chart-grid)"
                  opacity={0.45}
                />
                <XAxis
                  dataKey="risk_tier"
                  tick={CHART_AXIS_TICK}
                  stroke="var(--chart-grid)"
                />
                <YAxis
                  allowDecimals={false}
                  tick={CHART_AXIS_TICK}
                  stroke="var(--chart-grid)"
                />
                <Tooltip
                  content={
                    <ChartTooltip labelFormatter={(tier) => `${tier.toUpperCase()} RISK`} />
                  }
                  cursor={CHART_CURSOR}
                />
                <Bar dataKey="count" name="Systems" radius={[4, 4, 0, 0]}>
                  {risk_breakdown.map((entry) => (
                    <Cell
                      key={entry.risk_tier}
                      fill={
                        RISK_BAR_COLORS[entry.risk_tier.toLowerCase()] ||
                        "var(--chart-agent)"
                      }
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <DetectionQualityPanel report={detectionQuality} />

      {/* Executive AWS Footprint + ISO 42001 AIIA & EU AI Act Posture */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Cloud className="h-4 w-4 text-[var(--color-primary)]" aria-hidden="true" />
              <h3 className="text-sm font-bold text-[var(--color-heading)]">
                AWS AI Service Footprint
              </h3>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab("registry")}
              className="cursor-pointer text-xs font-semibold text-[var(--color-primary)] hover:underline"
            >
              View Registry
            </button>
          </div>
          <p className="mt-0.5 text-xs text-[var(--color-muted-foreground)]">
            Where Agentic vs. Non-Agentic AI workloads run across AWS services
          </p>

          <div className="mt-3 space-y-2.5">
            {serviceFootprint.map((item) => {
              const total = item.agents + item.nonAgents;
              const agentPct = (item.agents / maxServiceTotal) * 100;
              const nonAgentPct = (item.nonAgents / maxServiceTotal) * 100;
              return (
                <div key={item.service} className="space-y-1">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono-code font-semibold">{item.service}</span>
                    <span className="font-mono-code tabular-nums text-[var(--color-muted-foreground)]">
                      {total} total ({item.agents} agent / {item.nonAgents} non-agent)
                    </span>
                  </div>
                  <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-[var(--color-muted)]">
                    {item.agents > 0 && (
                      <div
                        className="h-full bg-[var(--chart-agent)]"
                        style={{ width: `${agentPct}%` }}
                        title={`${item.agents} Agentic AI`}
                      />
                    )}
                    {item.nonAgents > 0 && (
                      <div
                        className="h-full bg-[var(--chart-non-agent)]"
                        style={{ width: `${nonAgentPct}%` }}
                        title={`${item.nonAgents} Non-Agentic AI`}
                      />
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {/* EU AI Act Risk Breakdown */}
          {euBreakdown.length > 0 && (
            <div className="mt-4 border-t border-[var(--color-border)] pt-3">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-[var(--color-muted-foreground)]">
                <Scale className="h-3.5 w-3.5 text-[var(--color-primary)]" aria-hidden="true" />
                EU AI Act Regulatory Tier Breakdown
              </div>
              <div className="mt-2 flex flex-wrap gap-2">
                {euBreakdown.map((item) => (
                  <div
                    key={item.category}
                    className="inline-flex items-center gap-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-background)]/70 px-2.5 py-1.5"
                  >
                    <EuAiActBadge category={item.category} />
                    <span className="font-mono-code text-xs font-bold tabular-nums text-[var(--color-heading)]">
                      {item.count}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-[var(--color-accent)]" aria-hidden="true" />
              <h3 className="text-sm font-bold text-[var(--color-heading)]">
                ISO/IEC 42001 AIIA &amp; Remediation Priority
              </h3>
            </div>
            <span className="font-mono-code text-xs tabular-nums text-[var(--color-muted-foreground)]">
              PII-exposed: {governancePosture.piiCount}
            </span>
          </div>

          <div className="mt-3 grid grid-cols-3 gap-2 text-center">
            <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-2 dark:border-emerald-800 dark:bg-emerald-950/40">
              <div className="font-mono-code text-lg font-bold tabular-nums text-emerald-700 dark:text-emerald-300">
                {governancePosture.aiia.approved}
              </div>
              <div className="text-[11px] font-medium text-emerald-900 dark:text-emerald-200">
                AIIA Approved
              </div>
            </div>
            <div className="rounded-lg border border-amber-200 bg-amber-50/70 p-2 dark:border-amber-800 dark:bg-amber-950/40">
              <div className="font-mono-code text-lg font-bold tabular-nums text-amber-700 dark:text-amber-300">
                {governancePosture.aiia.in_progress}
              </div>
              <div className="text-[11px] font-medium text-amber-900 dark:text-amber-200">
                In Progress
              </div>
            </div>
            <div className="rounded-lg border border-red-200 bg-red-50/70 p-2 dark:border-red-800 dark:bg-red-950/40">
              <div className="font-mono-code text-lg font-bold tabular-nums text-red-700 dark:text-red-300">
                {governancePosture.aiia.not_started}
              </div>
              <div className="text-[11px] font-medium text-red-900 dark:text-red-200">
                Not Started
              </div>
            </div>
          </div>

          {governancePosture.lowestCompliance.length > 0 && (
            <div className="mt-3 border-t border-[var(--color-border)] pt-3">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-[var(--color-muted-foreground)]">
                Lowest-Scoring Systems (Click to Inspect Gaps)
              </div>
              <div className="mt-2 space-y-1.5">
                {governancePosture.lowestCompliance.map((sys) => (
                  <button
                    key={sys.system_id}
                    type="button"
                    onClick={() => onInspectSystem(sys)}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-background)]/60 px-2.5 py-1.5 text-left text-xs transition-colors hover:border-[var(--color-primary)] hover:bg-[var(--color-muted)]/60 focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
                  >
                    <div className="min-w-0">
                      <span className="font-semibold text-[var(--color-heading)]">
                        {sys.name}
                      </span>
                      <span className="ml-2 font-mono-code text-[11px] text-[var(--color-muted-foreground)]">
                        {sys.compliance_gaps.length} gap
                        {sys.compliance_gaps.length === 1 ? "" : "s"}
                        {sys.config_drift_detected ? " • DRIFT" : ""}
                      </span>
                    </div>
                    <CompliancePill score={sys.compliance_score} />
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Real-Time EventBridge / CloudTrail Live Trigger Feed */}
      <EventBridgeFeed
        events={events}
        awsRegion={awsRegion}
        databaseConnected={databaseConnected}
        busyAction={busyAction}
        readOnly={readOnly}
        onTriggerTestEvent={onTriggerTestEvent}
        onSelectTraceAgent={onSelectTraceAgent}
        compact
      />

      {/* Live Behavioral Alerts */}
      <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-[var(--color-destructive)]" aria-hidden="true" />
            <h3 className="text-sm font-bold text-[var(--color-heading)]">
              Recent Agentic Behavioral Anomalies (OpenTelemetry)
            </h3>
          </div>
          <div className="flex items-center gap-3 font-mono-code text-xs tabular-nums text-[var(--color-muted-foreground)]">
            <span>Tokens: {kpis.total_tokens.toLocaleString()}</span>
            <span>
              Observed cost: ${(finops?.observed_total_cost_usd ?? kpis.total_telemetry_cost_usd).toFixed(4)}
            </span>
            <button
              type="button"
              onClick={() => onNavigateTab("observability")}
              className="cursor-pointer font-sans font-semibold text-[var(--color-primary)] hover:underline"
            >
              All Traces
            </button>
          </div>
        </div>

        {recent_anomalies.length === 0 ? (
          <p className="mt-3 text-xs text-[var(--color-muted-foreground)]">
            No anomalies detected in the latest OpenTelemetry trace window.
          </p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--color-border)] text-[var(--color-muted-foreground)]">
                  <th className="py-2 pr-3 font-semibold">Agent</th>
                  <th className="py-2 pr-3 font-semibold">Anomaly &amp; Policy</th>
                  <th className="py-2 pr-3 font-semibold">Operation / Tool</th>
                  <th className="py-2 pr-3 font-semibold">Model</th>
                  <th className="py-2 pr-3 font-semibold">Executive Analysis / Reason</th>
                  <th className="py-2 text-right font-semibold">Duration / TTFT</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-border)]">
                {recent_anomalies.map((a) => (
                  <tr
                    key={a.span_id}
                    tabIndex={0}
                    role="button"
                    aria-label={`Inspect OTel traces for ${a.agent_name || a.workload_key}`}
                    onClick={() => onSelectTraceAgent(a.agent_name || a.workload_key)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onSelectTraceAgent(a.agent_name || a.workload_key);
                      }
                    }}
                    className="cursor-pointer transition-colors hover:bg-[var(--color-muted)]/60 focus-visible:bg-[var(--color-muted)]/80 focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
                  >
                    <td className="py-2.5 pr-3 font-semibold text-[var(--color-primary)]">
                      {a.agent_name || a.workload_key}
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="flex flex-col items-start gap-1">
                        <AnomalyBadge flag={a.behavior_anomaly_flag} />
                        {a.policy_violated && (
                          <span className="rounded border border-rose-300 bg-rose-50 px-1.5 py-0.5 font-mono-code text-[10px] font-semibold text-rose-900 dark:border-rose-700 dark:bg-rose-950/60 dark:text-rose-200">
                            {a.policy_violated}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono-code">
                      {a.operation_name}
                      {a.tool_name ? ` (${a.tool_name})` : ""}
                    </td>
                    <td className="py-2.5 pr-3 font-mono-code">{a.request_model || "-"}</td>
                    <td className="max-w-sm py-2.5 pr-3 text-[var(--color-muted-foreground)]">
                      <div className="line-clamp-2 text-[var(--color-foreground)]">
                        {a.anomaly_summary ||
                          a.guardrail_reason ||
                          a.error_type ||
                          "Latency / loop threshold exceeded"}
                      </div>
                    </td>
                    <td className="py-2.5 text-right font-mono-code tabular-nums">
                      <div>{a.duration_ms.toFixed(0)} ms</div>
                      {typeof a.ttft_ms === "number" && a.ttft_ms > 0 && (
                        <div className="text-[10px] text-[var(--color-muted-foreground)]">
                          TTFT {a.ttft_ms.toFixed(0)} ms
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
