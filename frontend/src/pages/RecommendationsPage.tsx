import {
  ArrowRight,
  ExternalLink,
  RefreshCw,
  RotateCcw,
  Search,
  Sparkles,
  TrendingDown,
} from "lucide-react";
import { useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  AgentBadge,
  ConfigDriftBadge,
  DataClassificationChip,
  EuAiActBadge,
  RiskBadge,
  SourceChip,
} from "../components/Badges";
import {
  CHART_AXIS_TICK,
  CHART_AXIS_TICK_SM,
  CHART_CURSOR,
  ChartEmptyState,
  ChartTooltip,
} from "../components/ChartHelpers";
import type { RecommendationsResponse, RegistrySystem } from "../types";

interface RecommendationsPageProps {
  data: RecommendationsResponse | null;
  systems: RegistrySystem[];
  loading: boolean;
  databaseConnected: boolean;
  busyAction: string;
  readOnly?: boolean;
  onInspectSystem: (system: RegistrySystem) => void;
  onRunCrawl: () => void;
}

export function RecommendationsPage({
  data,
  systems,
  loading,
  databaseConnected,
  busyAction,
  readOnly = false,
  onInspectSystem,
  onRunCrawl,
}: RecommendationsPageProps) {
  const [search, setSearch] = useState("");
  const [optimizableOnly, setOptimizableOnly] = useState(false);
  const [agentFilter, setAgentFilter] = useState<"all" | "agent" | "non_agent">("all");
  const [buFilter, setBuFilter] = useState("all");

  const systemMap = useMemo(() => {
    const m = new Map<string, RegistrySystem>();
    for (const s of systems) m.set(s.system_id, s);
    return m;
  }, [systems]);

  const items = data?.items ?? [];

  const businessUnits = useMemo(
    () => Array.from(new Set(items.map((i) => i.business_unit).filter(Boolean))).sort(),
    [items]
  );

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((item) => {
      if (optimizableOnly && item.estimated_cost_savings_pct <= 0) return false;
      if (agentFilter === "agent" && !item.is_agent) return false;
      if (agentFilter === "non_agent" && item.is_agent) return false;
      if (buFilter !== "all" && item.business_unit !== buFilter) return false;
      if (q) {
        const hay = `${item.name} ${item.business_unit} ${item.current_model} ${item.recommended_model} ${item.recommendation_rationale}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [items, search, optimizableOnly, agentFilter, buFilter]);

  const chartData = useMemo(
    () =>
      items
        .filter((i) => i.estimated_cost_savings_pct > 0)
        .slice(0, 8)
        .map((i) => ({
          name: i.name.length > 22 ? `${i.name.slice(0, 20)}…` : i.name,
          fullName: i.name,
          savings: i.estimated_cost_savings_pct,
        })),
    [items]
  );

  if (loading && !data) {
    return (
      <div className="space-y-4 animate-pulse" role="status" aria-label="Loading recommendations">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <div
              key={i}
              className="h-24 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)]"
            />
          ))}
        </div>
        <div className="h-64 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)]" />
      </div>
    );
  }

  if (!data || data.total_systems === 0) {
    return (
      <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-8 text-center shadow-xs">
        <Sparkles
          className="mx-auto h-10 w-10 text-[var(--color-accent)] opacity-85"
          aria-hidden="true"
        />
        <h3 className="mt-3 text-base font-bold text-[var(--color-heading)]">
          No Model-Fit Recommendations Yet
        </h3>
        <p className="mx-auto mt-1.5 max-w-md text-xs text-[var(--color-muted-foreground)]">
          Run an AWS Discovery Crawl to analyze workload complexity and generate Gemini best-fit
          model cost-optimization recommendations.
        </p>
        {databaseConnected && !readOnly && (
          <button
            type="button"
            disabled={Boolean(busyAction)}
            onClick={onRunCrawl}
            className="mt-4 inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-[var(--color-primary)] px-4 py-2 text-xs font-semibold text-[var(--color-on-primary)] hover:opacity-95 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${busyAction === "crawl" ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            Run AWS Crawl
          </button>
        )}
      </div>
    );
  }

  const hasFilters =
    Boolean(search.trim()) || optimizableOnly || agentFilter !== "all" || buFilter !== "all";
  const finops = data.finops;

  return (
    <div className="space-y-4">
      {/* Pillar C FinOps Summary */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs">
          <div className="text-xs font-semibold uppercase text-[var(--color-muted-foreground)]">
            Observed Discovered Spend
          </div>
          <div className="mt-1.5 font-mono-code text-2xl font-bold tabular-nums text-[var(--color-heading)]">
            ${(finops?.observed_total_cost_usd ?? 0).toFixed(4)}
          </div>
          <div className="mt-1 text-[11px] text-[var(--color-muted-foreground)]">
            {finops?.observed_trace_count ?? 0} traces • Self-dogfood: $
            {(finops?.platform_self_dogfood_cost_usd ?? 0).toFixed(4)}
          </div>
        </div>
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs">
          <div className="flex items-center justify-between text-xs font-semibold uppercase text-[var(--color-muted-foreground)]">
            <span>Verified Recorded Savings</span>
            <TrendingDown
              className="h-4 w-4 text-emerald-600 dark:text-emerald-400"
              aria-hidden="true"
            />
          </div>
          <div className="mt-1.5 font-mono-code text-2xl font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
            ${(finops?.observed_savings_on_recorded_spend_usd ?? 0).toFixed(4)}
          </div>
          <div className="mt-1 text-[11px] text-[var(--color-muted-foreground)]">
            {finops?.spend_weighted_savings_pct ?? 0}% spend-weighted reduction
          </div>
        </div>
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs">
          <div className="text-xs font-semibold uppercase text-[var(--color-muted-foreground)]">
            Right-Sizing Opportunities
          </div>
          <div className="mt-1.5 font-mono-code text-2xl font-bold tabular-nums text-[var(--color-accent)]">
            {data.optimizable_systems}
            <span className="ml-1 text-xs font-normal text-[var(--color-muted-foreground)]">
              / {data.total_systems}
            </span>
          </div>
          <div className="mt-1 text-[11px] text-[var(--color-muted-foreground)]">
            Catalog-verified model tier swaps
          </div>
        </div>
        <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs">
          <div className="text-xs font-semibold uppercase text-[var(--color-muted-foreground)]">
            Pricing Catalog Coverage
          </div>
          <div className="mt-1.5 font-mono-code text-2xl font-bold tabular-nums text-[var(--color-heading)]">
            {finops ? `${finops.pricing_coverage_pct}%` : "100%"}
          </div>
          <div className="mt-1 font-mono-code text-[11px] text-[var(--color-muted-foreground)]">
            Catalog v{finops?.pricing_catalog_version ?? "default"}
          </div>
        </div>
      </div>

      {/* ROI Comparison Chart */}
      <div
        className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs"
        aria-label="Bar chart comparing estimated cost savings percentage across optimizable AI workloads"
      >
        <h3 className="text-sm font-bold text-[var(--color-heading)]">
          Top Model Right-Sizing Savings Opportunities (%)
        </h3>
        <p className="text-xs text-[var(--color-muted-foreground)]">
          Estimated inference cost reduction when migrating from oversized models to best-fit tiers
        </p>
        <div className="mt-3 h-52 w-full">
          {chartData.length === 0 ? (
            <ChartEmptyState message="All discovered workloads are currently using optimal model tiers." />
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={chartData}
                layout="vertical"
                margin={{ top: 4, right: 24, left: 16, bottom: 4 }}
              >
                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="var(--chart-grid)"
                  opacity={0.45}
                />
                <XAxis
                  type="number"
                  domain={[0, 100]}
                  tick={CHART_AXIS_TICK}
                  stroke="var(--chart-grid)"
                  tickFormatter={(v: number) => `${v}%`}
                />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={150}
                  tick={CHART_AXIS_TICK_SM}
                  stroke="var(--chart-grid)"
                />
                <Tooltip content={<ChartTooltip valueSuffix="%" />} cursor={CHART_CURSOR} />
                <Bar
                  dataKey="savings"
                  name="Est. Cost Savings"
                  fill="var(--chart-savings)"
                  radius={[0, 4, 4, 0]}
                />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-3.5 shadow-xs">
        <div className="relative min-w-[200px] flex-1">
          <Search
            className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-[var(--color-muted-foreground)]"
            aria-hidden="true"
          />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by workload, current model, recommended model..."
            aria-label="Filter model recommendations"
            className="w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] py-1.5 pr-3 pl-9 text-sm focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value as "all" | "agent" | "non_agent")}
            aria-label="Filter recommendations by workload type"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
          >
            <option value="all">All Workloads</option>
            <option value="agent">Agents Only</option>
            <option value="non_agent">Non-Agents Only</option>
          </select>

          <select
            value={buFilter}
            onChange={(e) => setBuFilter(e.target.value)}
            aria-label="Filter recommendations by business unit"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
          >
            <option value="all">All Business Units</option>
            {businessUnits.map((bu) => (
              <option key={bu} value={bu}>
                {bu}
              </option>
            ))}
          </select>

          <label className="inline-flex cursor-pointer items-center gap-1.5 font-medium">
            <input
              type="checkbox"
              checked={optimizableOnly}
              onChange={(e) => setOptimizableOnly(e.target.checked)}
              className="h-4 w-4 accent-[var(--color-compliant)]"
            />
            Savings &gt; 0% Only
          </label>

          {hasFilters && (
            <button
              type="button"
              onClick={() => {
                setSearch("");
                setOptimizableOnly(false);
                setAgentFilter("all");
                setBuFilter("all");
              }}
              className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-semibold hover:bg-[var(--color-muted)]"
            >
              <RotateCcw className="h-3 w-3" aria-hidden="true" />
              Reset
            </button>
          )}
        </div>
      </div>

      {/* Recommendation Cards */}
      <div className="space-y-3">
        {filteredItems.map((item) => {
          const fullSystem = systemMap.get(item.system_id);
          return (
            <div
              key={item.system_id}
              className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-base font-bold text-[var(--color-heading)]">
                      {item.name}
                    </h3>
                    <AgentBadge isAgent={item.is_agent} />
                    <RiskBadge risk={item.risk_tier} />
                    <EuAiActBadge category={fullSystem?.eu_ai_act_category} />
                    <DataClassificationChip classification={fullSystem?.data_classification} />
                    <ConfigDriftBadge drifted={fullSystem?.config_drift_detected} />
                    <SourceChip source={item.classification_source} />
                  </div>
                  <p className="mt-1 text-xs text-[var(--color-muted-foreground)]">
                    {item.business_unit}
                    {fullSystem?.aws_service ? ` • ${fullSystem.aws_service}` : ""} • Complexity:{" "}
                    <code className="font-mono-code">{item.task_complexity_tier}</code>
                    {" • "}Observed / 1k calls:{" "}
                    <code className="font-mono-code">
                      {item.observed_cost_per_1k_invocations_usd !== null &&
                      item.observed_cost_per_1k_invocations_usd !== undefined
                        ? `$${item.observed_cost_per_1k_invocations_usd.toFixed(4)}`
                        : "—"}
                    </code>
                    {" • "}Savings / 1k calls:{" "}
                    <code className="font-mono-code text-emerald-700 dark:text-emerald-300">
                      {item.observed_savings_per_1k_invocations_usd !== null &&
                      item.observed_savings_per_1k_invocations_usd !== undefined
                        ? `$${item.observed_savings_per_1k_invocations_usd.toFixed(4)}`
                        : "—"}
                    </code>
                    {item.current_model_pricing_status === "unpriced" && (
                      <span className="ml-1.5 rounded bg-amber-100 px-1.5 py-0.5 font-mono-code text-[10px] font-semibold text-amber-900 dark:bg-amber-950/60 dark:text-amber-200">
                        unpriced
                      </span>
                    )}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2 font-mono-code text-xs tabular-nums">
                  <span className="rounded-md border border-[var(--color-border)] bg-[var(--color-muted)] px-2.5 py-1">
                    {item.current_model}
                  </span>
                  <ArrowRight
                    className="h-4 w-4 text-[var(--color-muted-foreground)]"
                    aria-hidden="true"
                  />
                  <span className="rounded-md border border-emerald-300 bg-emerald-50 px-2.5 py-1 font-semibold text-emerald-900 dark:border-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-200">
                    {item.recommended_model}
                  </span>
                  <span
                    className={`rounded-md px-2 py-1 font-bold text-[var(--color-on-primary)] ${
                      item.estimated_cost_savings_pct > 0
                        ? "bg-emerald-600 dark:bg-emerald-700"
                        : "bg-slate-600"
                    }`}
                  >
                    {item.estimated_cost_savings_pct > 0
                      ? `-${item.estimated_cost_savings_pct}%`
                      : "Optimal"}
                  </span>
                </div>
              </div>

              <div className="mt-3 flex flex-wrap items-start justify-between gap-3 rounded-lg bg-[var(--color-muted)]/50 p-3 text-xs">
                <div className="flex min-w-0 flex-1 items-start gap-2">
                  <Sparkles
                    className="mt-0.5 h-4 w-4 shrink-0 text-[var(--color-accent)]"
                    aria-hidden="true"
                  />
                  <p className="leading-relaxed">{item.recommendation_rationale}</p>
                </div>
                {fullSystem && (
                  <button
                    type="button"
                    onClick={() => onInspectSystem(fullSystem)}
                    className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-2.5 py-1 font-semibold text-[var(--color-primary)] hover:bg-[var(--color-muted)]"
                  >
                    Inspect Record
                    <ExternalLink className="h-3 w-3" aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>
          );
        })}

        {filteredItems.length === 0 && (
          <div className="rounded-xl border border-dashed border-[var(--color-border)] bg-[var(--color-card)] p-8 text-center text-xs text-[var(--color-muted-foreground)]">
            No model recommendations match your active filters.
          </div>
        )}
      </div>
    </div>
  );
}
