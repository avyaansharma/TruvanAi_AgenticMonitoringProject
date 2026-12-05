import {
  Activity,
  GitBranch,
  RotateCcw,
  Search,
  ShieldAlert,
  Sparkles,
  Table2,
  Zap,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { AnomalyBadge } from "../components/Badges";
import {
  CHART_AXIS_TICK,
  CHART_AXIS_TICK_SM,
  CHART_CURSOR,
  ChartEmptyState,
  ChartTooltip,
} from "../components/ChartHelpers";
import { EventBridgeFeed, type TestEventPreset } from "../components/EventBridgeFeed";
import { TraceWaterfall } from "../components/TraceWaterfall";
import type {
  GovernanceEvent,
  TelemetryMetricsResponse,
  TelemetrySpan,
  TraceGroup,
} from "../types";

interface ObservabilityPageProps {
  traces: TraceGroup[];
  metrics: TelemetryMetricsResponse | null;
  events: GovernanceEvent[];
  awsRegion: string;
  loading: boolean;
  databaseConnected: boolean;
  busyAction: string;
  readOnly?: boolean;
  initialAgentFilter?: string;
  onRunObserve: () => void;
  onTriggerTestEvent: (preset: TestEventPreset) => void;
}

type ViewMode = "waterfall" | "table";

export function ObservabilityPage({
  traces,
  metrics,
  events,
  awsRegion,
  loading,
  databaseConnected,
  busyAction,
  readOnly = false,
  initialAgentFilter = "",
  onRunObserve,
  onTriggerTestEvent,
}: ObservabilityPageProps) {
  const [viewMode, setViewMode] = useState<ViewMode>("waterfall");
  const [anomalyOnly, setAnomalyOnly] = useState(false);
  const [agentFilter, setAgentFilter] = useState(initialAgentFilter);
  const [spanSearch, setSpanSearch] = useState("");
  const [selectedTraceId, setSelectedTraceId] = useState<string>("");

  // Sync incoming filter (resolving workload_key -> matching trace agent_name cleanly if present)
  useEffect(() => {
    if (!initialAgentFilter) {
      setAgentFilter("");
      return;
    }
    const matched = traces.find(
      (t) => t.agent_name === initialAgentFilter || t.workload_key === initialAgentFilter
    );
    setAgentFilter(matched?.agent_name || initialAgentFilter);
  }, [initialAgentFilter, traces]);

  const filteredTraces = useMemo(() => {
    return traces.filter((t) => {
      if (anomalyOnly && !t.has_anomaly) return false;
      if (agentFilter && t.agent_name !== agentFilter && t.workload_key !== agentFilter) {
        return false;
      }
      return true;
    });
  }, [traces, anomalyOnly, agentFilter]);

  const activeTrace = useMemo(() => {
    return (
      filteredTraces.find((t) => t.trace_id === selectedTraceId) ||
      filteredTraces[0] ||
      null
    );
  }, [filteredTraces, selectedTraceId]);

  const uniqueAgents = useMemo(
    () => Array.from(new Set(traces.map((t) => t.agent_name || t.workload_key).filter(Boolean))).sort(),
    [traces]
  );

  // Flattened span rows for the Span Telemetry Table
  const filteredSpans = useMemo(() => {
    const q = spanSearch.trim().toLowerCase();
    const list: (TelemetrySpan & { trace_agent_name: string })[] = [];
    for (const tr of filteredTraces) {
      for (const sp of tr.spans) {
        if (anomalyOnly && sp.behavior_anomaly_flag === "none") continue;
        if (q) {
          const hay = `${tr.agent_name} ${sp.service_name || ""} ${sp.operation_name} ${sp.tool_name || ""} ${sp.request_model} ${sp.policy_violated || ""} ${sp.anomaly_summary || ""} ${sp.cloudwatch_log_stream || ""} ${sp.behavior_anomaly_flag}`.toLowerCase();
          if (!hay.includes(q)) continue;
        }
        list.push({ ...sp, trace_agent_name: tr.agent_name });
      }
    }
    return list;
  }, [filteredTraces, anomalyOnly, spanSearch]);

  const summary = useMemo(() => {
    if (metrics?.summary) {
      return {
        totalTraces: metrics.summary.total_traces,
        totalSpans: metrics.summary.total_spans,
        totalTokens: metrics.summary.total_tokens,
        totalCost: metrics.summary.total_cost_usd,
        guardrails: metrics.summary.guardrails,
        anomalies: metrics.summary.anomalies,
        avgTtftMs: metrics.summary.avg_measured_ttft_ms,
        avgTps: metrics.summary.avg_tps,
      };
    }

    let totalSpans = 0;
    let totalTokens = 0;
    let totalCost = 0;
    let guardrails = 0;
    let anomalies = 0;
    let ttftSum = 0;
    let ttftCount = 0;
    let tpsSum = 0;
    let tpsCount = 0;

    for (const tr of traces) {
      totalSpans += tr.span_count;
      totalTokens += tr.total_input_tokens + tr.total_output_tokens;
      totalCost += tr.total_cost_usd;
      for (const sp of tr.spans) {
        if (sp.guardrail_triggered) guardrails += 1;
        if (sp.behavior_anomaly_flag !== "none") anomalies += 1;
        if (typeof sp.ttft_ms === "number" && sp.ttft_ms > 0 && !sp.ttft_estimated) {
          ttftSum += sp.ttft_ms;
          ttftCount += 1;
        }
        if (typeof sp.tokens_per_second === "number" && sp.tokens_per_second > 0) {
          tpsSum += sp.tokens_per_second;
          tpsCount += 1;
        }
      }
    }
    return {
      totalTraces: traces.length,
      totalSpans,
      totalTokens,
      totalCost,
      guardrails,
      anomalies,
      avgTtftMs: ttftCount > 0 ? ttftSum / ttftCount : null,
      avgTps: tpsCount > 0 ? tpsSum / tpsCount : null,
    };
  }, [metrics, traces]);

  if (loading && traces.length === 0) {
    return (
      <div className="space-y-4 animate-pulse" role="status" aria-label="Loading OTel traces">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
          {Array.from({ length: 5 }).map((_, i) => (
            <div
              key={i}
              className="h-20 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)]"
            />
          ))}
        </div>
        <div className="h-64 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)]" />
      </div>
    );
  }

  if (traces.length === 0) {
    return (
      <div className="space-y-4">
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-8 text-center shadow-xs">
          <Activity
            className="mx-auto h-10 w-10 text-[var(--color-accent)] opacity-85"
            aria-hidden="true"
          />
          <h3 className="mt-3 text-base font-bold text-[var(--color-heading)]">
            No OpenTelemetry Agent Traces Ingested Yet
          </h3>
          <p className="mx-auto mt-1.5 max-w-lg text-xs text-[var(--color-muted-foreground)]">
            Run the Observability Sync agent to ingest GenAI OpenTelemetry spans, detect tool-retry
            loops, surface guardrail interventions, and compute per-agent token costs.
          </p>
          {databaseConnected && !readOnly && (
            <button
              type="button"
              disabled={Boolean(busyAction)}
              onClick={onRunObserve}
              className="mt-4 inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-[var(--color-accent)] px-4 py-2 text-xs font-semibold text-white hover:opacity-95 disabled:opacity-50"
            >
              <Activity className="h-3.5 w-3.5" aria-hidden="true" />
              {busyAction === "observe" ? "Syncing OTel..." : "Sync OTel Traces"}
            </button>
          )}
        </div>
        <EventBridgeFeed
          events={events}
          awsRegion={awsRegion}
          databaseConnected={databaseConnected}
          busyAction={busyAction}
          readOnly={readOnly}
          onTriggerTestEvent={onTriggerTestEvent}
        />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Telemetry Summary Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-3.5 shadow-xs">
          <div className="text-[11px] font-semibold uppercase text-[var(--color-muted-foreground)]">
            Traces / Spans
          </div>
          <div className="mt-1 font-mono-code text-xl font-bold tabular-nums text-[var(--color-heading)]">
            {summary.totalTraces}{" "}
            <span className="text-xs font-normal text-[var(--color-muted-foreground)]">
              ({summary.totalSpans} spans)
            </span>
          </div>
        </div>
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-3.5 shadow-xs">
          <div className="text-[11px] font-semibold uppercase text-[var(--color-muted-foreground)]">
            Total Token Volume
          </div>
          <div className="mt-1 font-mono-code text-xl font-bold tabular-nums text-[var(--color-heading)]">
            {summary.totalTokens.toLocaleString()}
          </div>
        </div>
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-3.5 shadow-xs">
          <div className="flex items-center justify-between text-[11px] font-semibold uppercase text-[var(--color-muted-foreground)]">
            <span>Avg TTFT / Speed</span>
            <Zap className="h-3.5 w-3.5 text-[var(--color-accent)]" aria-hidden="true" />
          </div>
          <div className="mt-1 font-mono-code text-lg font-bold tabular-nums text-[var(--color-heading)]">
            {summary.avgTtftMs !== null ? `${summary.avgTtftMs.toFixed(0)} ms` : "—"}
            {summary.avgTps !== null && (
              <span className="ml-1.5 text-xs font-normal text-[var(--color-muted-foreground)]">
                ({summary.avgTps.toFixed(0)} tok/s)
              </span>
            )}
          </div>
        </div>
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-3.5 shadow-xs">
          <div className="text-[11px] font-semibold uppercase text-[var(--color-muted-foreground)]">
            Observed Cost
          </div>
          <div className="mt-1 font-mono-code text-xl font-bold tabular-nums text-emerald-700 dark:text-emerald-300">
            ${summary.totalCost.toFixed(4)}
          </div>
        </div>
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-3.5 shadow-xs">
          <div className="flex items-center justify-between text-[11px] font-semibold uppercase text-[var(--color-muted-foreground)]">
            <span>Anomalies &amp; Guardrails</span>
            <ShieldAlert className="h-3.5 w-3.5 text-[var(--color-destructive)]" aria-hidden="true" />
          </div>
          <div className="mt-1 font-mono-code text-xl font-bold tabular-nums text-[var(--color-destructive)]">
            {summary.anomalies}{" "}
            <span className="text-xs font-normal text-[var(--color-muted-foreground)]">
              ({summary.guardrails} guardrails)
            </span>
          </div>
        </div>
      </div>

      {/* Pillar B: Audit, Crawl & Runtime Observability Performance */}
      {metrics?.audit_performance && (
        <div className="space-y-3 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-bold text-[var(--color-heading)]">
                Audit &amp; Runtime Observability Performance (Pillar B)
              </h3>
              <p className="text-xs text-[var(--color-muted-foreground)]">
                Measured crawler/observer execution latency, cache/watermark skip rates, and
                discovered vs. self-dogfood runtime SLOs
              </p>
            </div>
            {metrics.pricing_coverage && (
              <span className="rounded-full border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-0.5 font-mono-code text-[11px] tabular-nums text-[var(--color-muted-foreground)]">
                Pricing Coverage: {metrics.pricing_coverage.pricing_coverage_pct}% (catalog{" "}
                {metrics.pricing_coverage.pricing_catalog_version})
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-background)]/60 p-3">
              <div className="text-[11px] font-semibold uppercase text-[var(--color-muted-foreground)]">
                Latest Crawl Duration
              </div>
              <div className="mt-1 font-mono-code text-lg font-bold tabular-nums text-[var(--color-heading)]">
                {metrics.audit_performance.crawl_performance.latest_crawl_duration_ms !== null
                  ? `${metrics.audit_performance.crawl_performance.latest_crawl_duration_ms.toFixed(0)} ms`
                  : "—"}
              </div>
              <div className="mt-0.5 text-[11px] text-[var(--color-muted-foreground)]">
                Run: {metrics.audit_performance.crawl_performance.latest_run_type ?? "none"}
                {metrics.audit_performance.crawl_performance.warm_vs_cold_speedup_pct !== null
                  ? ` • ${metrics.audit_performance.crawl_performance.warm_vs_cold_speedup_pct}% warm speedup`
                  : ""}
              </div>
            </div>

            <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-background)]/60 p-3">
              <div className="text-[11px] font-semibold uppercase text-[var(--color-muted-foreground)]">
                Crawl Cache Efficiency
              </div>
              <div className="mt-1 font-mono-code text-lg font-bold tabular-nums text-emerald-700 dark:text-emerald-300">
                {metrics.audit_performance.crawl_efficiency.cache_hit_rate_pct}%
              </div>
              <div className="mt-0.5 text-[11px] text-[var(--color-muted-foreground)]">
                S3 ETag skip: {metrics.audit_performance.crawl_efficiency.s3_etag_skip_rate_pct}% •{" "}
                {metrics.audit_performance.crawl_efficiency.gemini_calls_made} Gemini calls
              </div>
            </div>

            <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-background)]/60 p-3">
              <div className="text-[11px] font-semibold uppercase text-[var(--color-muted-foreground)]">
                Latest Observer Sync
              </div>
              <div className="mt-1 font-mono-code text-lg font-bold tabular-nums text-[var(--color-heading)]">
                {metrics.audit_performance.observer_performance.latest_observe_duration_ms !== null
                  ? `${metrics.audit_performance.observer_performance.latest_observe_duration_ms.toFixed(0)} ms`
                  : "—"}
              </div>
              <div className="mt-0.5 text-[11px] text-[var(--color-muted-foreground)]">
                {metrics.audit_performance.observer_performance.spans_ingested} spans •{" "}
                {metrics.audit_performance.observer_performance.s3_watermark_skip_rate_pct}% S3
                watermark skip
              </div>
            </div>

            <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-background)]/60 p-3">
              <div className="text-[11px] font-semibold uppercase text-[var(--color-muted-foreground)]">
                Discovered Trace Latency
              </div>
              <div className="mt-1 font-mono-code text-lg font-bold tabular-nums text-[var(--color-heading)]">
                p50{" "}
                {metrics.audit_performance.runtime_observability_slos.discovered.p50_trace_duration_ms.toFixed(
                  0
                )}
                ms
              </div>
              <div className="mt-0.5 text-[11px] text-[var(--color-muted-foreground)]">
                p95{" "}
                {metrics.audit_performance.runtime_observability_slos.discovered.p95_trace_duration_ms.toFixed(
                  0
                )}
                ms •{" "}
                {
                  metrics.audit_performance.runtime_observability_slos.discovered
                    .trace_anomaly_rate_pct
                }
                % anomalous
              </div>
            </div>
          </div>

          {/* Runtime Observability SLOs: Discovered vs Self-Dogfood */}
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
            {(
              [
                {
                  title: "Discovered Workloads SLOs",
                  bucket: metrics.audit_performance.runtime_observability_slos.discovered,
                },
                {
                  title: "Self-Dogfood Platform SLOs",
                  bucket: metrics.audit_performance.runtime_observability_slos.self_dogfood,
                },
              ] as const
            ).map(({ title, bucket }) => (
              <div
                key={title}
                className="rounded-lg border border-[var(--color-border)] bg-[var(--color-background)]/40 p-3 text-xs"
              >
                <div className="font-semibold text-[var(--color-heading)]">{title}</div>
                <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 font-mono-code text-[11px] tabular-nums text-[var(--color-muted-foreground)]">
                  <span>{bucket.trace_count} traces</span>
                  <span>{bucket.span_count} spans</span>
                  <span>Anomaly: {bucket.trace_anomaly_rate_pct}%</span>
                  <span>Span Err: {bucket.span_error_rate_pct}%</span>
                  <span>p50: {bucket.p50_trace_duration_ms.toFixed(0)}ms</span>
                  <span>p95: {bucket.p95_trace_duration_ms.toFixed(0)}ms</span>
                </div>
              </div>
            ))}
          </div>

          {/* Recent Crawl Iterations Table */}
          {metrics.audit_performance.crawl_performance.crawl_history.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--color-border)] text-[var(--color-muted-foreground)]">
                    <th className="py-1.5 pr-3 font-semibold">Timestamp</th>
                    <th className="py-1.5 pr-3 font-semibold">Run Type</th>
                    <th className="py-1.5 pr-3 text-right font-semibold">Duration</th>
                    <th className="py-1.5 pr-3 text-right font-semibold">Discovered</th>
                    <th className="py-1.5 pr-3 text-right font-semibold">Cached / Reclass.</th>
                    <th className="py-1.5 pr-3 text-right font-semibold">S3 ETag Skip</th>
                    <th className="py-1.5 text-right font-semibold">Gemini Calls</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--color-border)] font-mono-code text-[11px] tabular-nums">
                  {metrics.audit_performance.crawl_performance.crawl_history
                    .slice(0, 6)
                    .map((entry) => (
                      <tr key={entry.trace_id}>
                        <td className="py-1.5 pr-3 text-[var(--color-muted-foreground)]">
                          {entry.timestamp ? entry.timestamp.replace("T", " ").slice(0, 19) : "—"}
                        </td>
                        <td className="py-1.5 pr-3 font-semibold uppercase">{entry.run_type}</td>
                        <td className="py-1.5 pr-3 text-right">{entry.duration_ms.toFixed(0)} ms</td>
                        <td className="py-1.5 pr-3 text-right">{entry.discovered_count}</td>
                        <td className="py-1.5 pr-3 text-right">
                          {entry.cached_count} / {entry.reclassified_count}
                        </td>
                        <td className="py-1.5 pr-3 text-right">{entry.s3_etag_skipped_count}</td>
                        <td className="py-1.5 text-right">{entry.gemini_calls_made}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Telemetry Charts */}
      {metrics && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div
            className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs"
            aria-label="Bar chart showing execute_tool invocation frequency"
          >
            <h3 className="text-sm font-bold text-[var(--color-heading)]">
              Tool Call Frequency (execute_tool spans)
            </h3>
            <div className="mt-2 h-48 w-full">
              {metrics.tool_frequency.length === 0 ? (
                <ChartEmptyState message="No execute_tool spans recorded in current traces." />
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={metrics.tool_frequency.slice(0, 8)}
                    margin={{ top: 8, right: 12, left: -20, bottom: 26 }}
                  >
                    <CartesianGrid
                      strokeDasharray="3 3"
                      stroke="var(--chart-grid)"
                      opacity={0.45}
                    />
                    <XAxis
                      dataKey="tool_name"
                      tick={CHART_AXIS_TICK_SM}
                      stroke="var(--chart-grid)"
                      interval={0}
                      angle={-15}
                      textAnchor="end"
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={CHART_AXIS_TICK}
                      stroke="var(--chart-grid)"
                    />
                    <Tooltip content={<ChartTooltip />} cursor={CHART_CURSOR} />
                    <Bar
                      dataKey="invocations"
                      name="Tool Invocations"
                      fill="var(--chart-tool)"
                      radius={[4, 4, 0, 0]}
                    />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>

          <div
            className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs"
            aria-label="Bar chart showing behavioral anomalies detected"
          >
            <h3 className="text-sm font-bold text-[var(--color-heading)]">
              Behavioral Anomalies Detected
            </h3>
            <div className="mt-2 h-48 w-full">
              {metrics.anomaly_breakdown.length === 0 ? (
                <ChartEmptyState message="Zero behavioral anomalies detected across ingested traces." />
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={metrics.anomaly_breakdown}
                    margin={{ top: 8, right: 12, left: -20, bottom: 16 }}
                  >
                    <CartesianGrid
                      strokeDasharray="3 3"
                      stroke="var(--chart-grid)"
                      opacity={0.45}
                    />
                    <XAxis
                      dataKey="anomaly_type"
                      tick={CHART_AXIS_TICK}
                      stroke="var(--chart-grid)"
                      tickFormatter={(v: string) => v.replace(/_/g, " ")}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={CHART_AXIS_TICK}
                      stroke="var(--chart-grid)"
                    />
                    <Tooltip
                      content={
                        <ChartTooltip
                          labelFormatter={(l) => l.replace(/_/g, " ").toUpperCase()}
                        />
                      }
                      cursor={CHART_CURSOR}
                    />
                    <Bar
                      dataKey="count"
                      name="Spans Flagged"
                      fill="var(--chart-anomaly)"
                      radius={[4, 4, 0, 0]}
                    />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Per-Agent Token, Cost & Guardrail Breakdown */}
      {metrics && metrics.agent_breakdown.length > 0 && (
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-bold text-[var(--color-heading)]">
                Per-Agent Token, Cost &amp; Guardrail Breakdown
              </h3>
              <p className="text-xs text-[var(--color-muted-foreground)]">
                Click any agent row to filter the OpenTelemetry waterfall and span telemetry table
                below
              </p>
            </div>
            {agentFilter && (
              <button
                type="button"
                onClick={() => setAgentFilter("")}
                className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1 text-xs font-semibold hover:bg-[var(--color-muted)]"
              >
                <RotateCcw className="h-3 w-3" aria-hidden="true" />
                Show All Agents
              </button>
            )}
          </div>
          <div className="mt-3 overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--color-border)] text-[var(--color-muted-foreground)]">
                  <th className="py-2 pr-3 font-semibold">Agent / System</th>
                  <th className="py-2 pr-3 text-right font-semibold">Spans</th>
                  <th className="py-2 pr-3 text-right font-semibold">Input Tokens</th>
                  <th className="py-2 pr-3 text-right font-semibold">Output Tokens</th>
                  <th className="py-2 pr-3 text-right font-semibold">Est. Cost (USD)</th>
                  <th className="py-2 pr-3 text-right font-semibold">Guardrails</th>
                  <th className="py-2 text-right font-semibold">Anomalies</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-border)]">
                {metrics.agent_breakdown.map((row) => {
                  const isFiltered = agentFilter === row.agent_name;
                  return (
                    <tr
                      key={row.agent_name}
                      tabIndex={0}
                      role="button"
                      aria-pressed={isFiltered}
                      onClick={() =>
                        setAgentFilter((cur) => (cur === row.agent_name ? "" : row.agent_name))
                      }
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setAgentFilter((cur) =>
                            cur === row.agent_name ? "" : row.agent_name
                          );
                        }
                      }}
                      className={`cursor-pointer transition-colors ${
                        isFiltered
                          ? "bg-blue-50/80 dark:bg-blue-950/50"
                          : "hover:bg-[var(--color-muted)]/55"
                      }`}
                    >
                      <td className="py-2 pr-3 font-semibold text-[var(--color-primary)]">
                        {row.agent_name}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono-code tabular-nums">
                        {row.spans}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono-code tabular-nums">
                        {row.input_tokens.toLocaleString()}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono-code tabular-nums">
                        {row.output_tokens.toLocaleString()}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono-code font-semibold tabular-nums">
                        ${row.cost_usd.toFixed(5)}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono-code tabular-nums">
                        <span
                          className={
                            row.guardrails > 0
                              ? "font-semibold text-amber-700 dark:text-amber-300"
                              : "text-[var(--color-muted-foreground)]"
                          }
                        >
                          {row.guardrails}
                        </span>
                      </td>
                      <td className="py-2 text-right font-mono-code tabular-nums">
                        <span
                          className={
                            row.anomalies > 0
                              ? "font-bold text-red-700 dark:text-red-300"
                              : "text-emerald-700 dark:text-emerald-300"
                          }
                        >
                          {row.anomalies}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Filter Bar + Waterfall / Span Table Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-3.5 shadow-xs">
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <div
            className="inline-flex rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] p-0.5"
            role="tablist"
            aria-label="Observability inspection view"
          >
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === "waterfall"}
              onClick={() => setViewMode("waterfall")}
              className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md px-2.5 py-1 font-semibold transition-colors ${
                viewMode === "waterfall"
                  ? "bg-[var(--color-primary)] text-white"
                  : "text-[var(--color-muted-foreground)] hover:text-[var(--color-foreground)]"
              }`}
            >
              <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
              Trace Waterfall
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === "table"}
              onClick={() => setViewMode("table")}
              className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md px-2.5 py-1 font-semibold transition-colors ${
                viewMode === "table"
                  ? "bg-[var(--color-primary)] text-white"
                  : "text-[var(--color-muted-foreground)] hover:text-[var(--color-foreground)]"
              }`}
            >
              <Table2 className="h-3.5 w-3.5" aria-hidden="true" />
              Span Telemetry Table ({filteredSpans.length})
            </button>
          </div>

          <select
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value)}
            aria-label="Filter traces by Agent"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
          >
            <option value="">All Agents &amp; Systems ({traces.length} traces)</option>
            {agentFilter && !uniqueAgents.includes(agentFilter) && (
              <option value={agentFilter}>{agentFilter}</option>
            )}
            {uniqueAgents.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>

          <label className="inline-flex cursor-pointer items-center gap-2 font-medium">
            <input
              type="checkbox"
              checked={anomalyOnly}
              onChange={(e) => setAnomalyOnly(e.target.checked)}
              className="h-4 w-4 accent-[var(--color-destructive)]"
            />
            Anomalies Only
          </label>

          {viewMode === "table" && (
            <div className="relative min-w-[200px]">
              <Search
                className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[var(--color-muted-foreground)]"
                aria-hidden="true"
              />
              <input
                type="search"
                value={spanSearch}
                onChange={(e) => setSpanSearch(e.target.value)}
                placeholder="Search spans, policies, streams..."
                aria-label="Search span telemetry table"
                className="w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] py-1 pr-2.5 pl-8 text-xs focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
              />
            </div>
          )}

          {(agentFilter || anomalyOnly || spanSearch) && (
            <button
              type="button"
              onClick={() => {
                setAgentFilter("");
                setAnomalyOnly(false);
                setSpanSearch("");
              }}
              className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1 font-semibold hover:bg-[var(--color-muted)]"
            >
              <RotateCcw className="h-3 w-3" aria-hidden="true" />
              Clear
            </button>
          )}
        </div>
        <span className="font-mono-code text-xs tabular-nums text-[var(--color-muted-foreground)]">
          {viewMode === "waterfall"
            ? `Showing ${filteredTraces.length} OpenTelemetry trace${filteredTraces.length === 1 ? "" : "s"}`
            : `Showing ${filteredSpans.length} OTel GenAI span${filteredSpans.length === 1 ? "" : "s"}`}
        </span>
      </div>

      {/* View Mode 1: Master-Detail Trace Waterfall */}
      {viewMode === "waterfall" ? (
        filteredTraces.length === 0 ? (
          <div className="rounded-xl border border-dashed border-[var(--color-border)] bg-[var(--color-card)] p-8 text-center text-xs text-[var(--color-muted-foreground)]">
            No OpenTelemetry traces match your current filter criteria.
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="space-y-2 lg:col-span-5">
              {filteredTraces.map((tr) => {
                const isSelected = activeTrace?.trace_id === tr.trace_id;
                const firstSummary = tr.spans.find((s) => s.anomaly_summary)?.anomaly_summary;
                const firstPolicy = tr.spans.find((s) => s.policy_violated)?.policy_violated;

                return (
                  <button
                    key={tr.trace_id}
                    type="button"
                    onClick={() => setSelectedTraceId(tr.trace_id)}
                    aria-current={isSelected ? "true" : undefined}
                    className={`w-full cursor-pointer rounded-xl border p-3 text-left transition-colors focus-visible:outline-2 focus-visible:outline-[var(--color-primary)] ${
                      isSelected
                        ? "border-[var(--color-primary)] bg-blue-50/75 dark:bg-blue-950/45"
                        : "border-[var(--color-border)] bg-[var(--color-card)] hover:bg-[var(--color-muted)]/50"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-bold text-[var(--color-heading)]">
                        {tr.agent_name}
                      </span>
                      {tr.has_anomaly ? (
                        <AnomalyBadge flag={tr.anomaly_flags[0]} />
                      ) : (
                        <AnomalyBadge flag="none" />
                      )}
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 font-mono-code text-[11px] tabular-nums text-[var(--color-muted-foreground)]">
                      <span>{tr.span_count} spans</span>
                      <span>
                        {(tr.total_input_tokens + tr.total_output_tokens).toLocaleString()} tok
                      </span>
                      <span>{tr.total_duration_ms.toFixed(0)} ms</span>
                      <span>${tr.total_cost_usd.toFixed(5)}</span>
                    </div>
                    {(firstPolicy || firstSummary) && (
                      <div className="mt-2 flex items-start gap-1.5 border-t border-[var(--color-border)] pt-1.5 text-[11px] text-[var(--color-muted-foreground)]">
                        <Sparkles
                          className="mt-0.5 h-3 w-3 shrink-0 text-[var(--color-accent)]"
                          aria-hidden="true"
                        />
                        <span className="line-clamp-2">
                          {firstPolicy ? `[${firstPolicy}] ` : ""}
                          {firstSummary || "Policy violation detected"}
                        </span>
                      </div>
                    )}
                  </button>
                );
              })}
            </div>

            <div className="lg:col-span-7">
              <TraceWaterfall trace={activeTrace} />
            </div>
          </div>
        )
      ) : (
        /* View Mode 2: Full OTel GenAI Span Telemetry Table */
        <div className="overflow-x-auto rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] shadow-xs">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[var(--color-border)] bg-[var(--color-muted)]/60 text-[var(--color-muted-foreground)]">
                <th className="px-3 py-2.5 font-semibold">Agent / Service</th>
                <th className="px-3 py-2.5 font-semibold">Operation / Tool</th>
                <th className="px-3 py-2.5 font-semibold">Model</th>
                <th className="px-3 py-2.5 text-right font-semibold">TTFT / Speed</th>
                <th className="px-3 py-2.5 text-right font-semibold">Tokens (In/Out)</th>
                <th className="px-3 py-2.5 text-right font-semibold">Duration / Cost</th>
                <th className="px-3 py-2.5 font-semibold">Anomaly &amp; Policy</th>
                <th className="px-3 py-2.5 font-semibold">Gemini Summary &amp; CW Stream</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-border)]">
              {filteredSpans.map((sp) => (
                <tr
                  key={sp.span_id}
                  tabIndex={0}
                  role="button"
                  aria-label={`Open waterfall trace for ${sp.trace_agent_name} ${sp.operation_name}`}
                  onClick={() => {
                    setSelectedTraceId(sp.trace_id);
                    setViewMode("waterfall");
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setSelectedTraceId(sp.trace_id);
                      setViewMode("waterfall");
                    }
                  }}
                  className="cursor-pointer transition-colors hover:bg-[var(--color-muted)]/55 focus-visible:bg-[var(--color-muted)]/75 focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
                >
                  <td className="px-3 py-2.5">
                    <div className="font-semibold text-[var(--color-primary)]">
                      {sp.trace_agent_name}
                    </div>
                    {sp.service_name && (
                      <div className="font-mono-code text-[10px] text-[var(--color-muted-foreground)]">
                        {sp.service_name}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2.5 font-mono-code">
                    <div className="font-semibold">
                      {sp.operation_name}
                      {sp.tool_name ? ` (${sp.tool_name})` : ""}
                    </div>
                    <div className="text-[10px] text-[var(--color-muted-foreground)]">
                      {sp.span_kind}
                      {typeof sp.reasoning_steps_count === "number" &&
                      sp.reasoning_steps_count > 0
                        ? ` • ${sp.reasoning_steps_count} steps`
                        : ""}
                      {sp.retry_count > 0 ? ` • retry #${sp.retry_count}` : ""}
                    </div>
                  </td>
                  <td className="px-3 py-2.5 font-mono-code">{sp.request_model || "-"}</td>
                  <td className="px-3 py-2.5 text-right font-mono-code tabular-nums">
                    <div className="inline-flex items-center justify-end gap-1">
                      {typeof sp.ttft_ms === "number" && sp.ttft_ms > 0 ? (
                        <>
                          <span>{sp.ttft_ms.toFixed(0)} ms</span>
                          {sp.ttft_estimated && (
                            <span
                              title="Estimated TTFT (fallback heuristic — excluded from measured avg)"
                              className="rounded bg-amber-100 px-1 py-0.5 text-[9px] font-semibold uppercase text-amber-800 dark:bg-amber-900/60 dark:text-amber-200"
                            >
                              est.
                            </span>
                          )}
                        </>
                      ) : (
                        "—"
                      )}
                    </div>
                    <div className="text-[10px] text-[var(--color-muted-foreground)]">
                      {typeof sp.tokens_per_second === "number" && sp.tokens_per_second > 0
                        ? `${sp.tokens_per_second.toFixed(1)} tok/s`
                        : "—"}
                    </div>
                  </td>
                  <td className="px-3 py-2.5 text-right font-mono-code tabular-nums">
                    {sp.input_tokens.toLocaleString()} / {sp.output_tokens.toLocaleString()}
                  </td>
                  <td className="px-3 py-2.5 text-right font-mono-code tabular-nums">
                    <div>{sp.duration_ms.toFixed(0)} ms</div>
                    <div className="text-[10px] text-[var(--color-muted-foreground)]">
                      ${sp.estimated_cost_usd.toFixed(5)}
                    </div>
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="flex flex-col items-start gap-1">
                      <AnomalyBadge flag={sp.behavior_anomaly_flag} />
                      {sp.policy_violated && (
                        <span className="rounded border border-rose-300 bg-rose-50 px-1.5 py-0.5 font-mono-code text-[10px] font-semibold text-rose-900 dark:border-rose-700 dark:bg-rose-950/60 dark:text-rose-200">
                          {sp.policy_violated}
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="max-w-xs px-3 py-2.5 text-[11px] text-[var(--color-muted-foreground)]">
                    {sp.anomaly_summary ? (
                      <div className="line-clamp-2 text-[var(--color-foreground)]">
                        {sp.anomaly_summary}
                      </div>
                    ) : sp.guardrail_reason ? (
                      <div className="line-clamp-2">{sp.guardrail_reason}</div>
                    ) : (
                      <span>—</span>
                    )}
                    {sp.cloudwatch_log_stream && (
                      <div className="mt-0.5 truncate font-mono-code text-[10px] text-[var(--color-muted-foreground)]">
                        cw: {sp.cloudwatch_log_stream}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
              {filteredSpans.length === 0 && (
                <tr>
                  <td
                    colSpan={8}
                    className="px-4 py-8 text-center text-xs text-[var(--color-muted-foreground)]"
                  >
                    No OpenTelemetry spans match your current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* EventBridge Real-Time Feed */}
      <EventBridgeFeed
        events={events}
        awsRegion={awsRegion}
        databaseConnected={databaseConnected}
        busyAction={busyAction}
        readOnly={readOnly}
        onTriggerTestEvent={onTriggerTestEvent}
        onSelectTraceAgent={(name) => setAgentFilter(name)}
      />
    </div>
  );
}
