import { ArrowUpDown, Download, RefreshCw, RotateCcw, Search, ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  AgentBadge,
  AiiaStatusBadge,
  AwsProvenancePills,
  CompliancePill,
  ConfigDriftBadge,
  DataClassificationChip,
  DiscoverySourceBadge,
  EuAiActBadge,
  MissingInAwsBadge,
  RiskBadge,
} from "../components/Badges";
import type { RegistryFilterPreset, RegistrySystem } from "../types";

interface RegistryPageProps {
  systems: RegistrySystem[];
  loading: boolean;
  databaseConnected: boolean;
  busyAction: string;
  readOnly?: boolean;
  filterPreset?: RegistryFilterPreset | null;
  onInspectSystem: (system: RegistrySystem) => void;
  onRunCrawl: () => void;
}

type SortKey = "name" | "risk_tier" | "compliance_score" | "gaps";
type SortDir = "asc" | "desc";

const RISK_ORDER: Record<string, number> = {
  prohibited: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function escapeCsvCell(value: unknown): string {
  let str = String(value ?? "");
  if (/^[=+\-@\t\r]/.test(str) || /^[ \t]+[=+\-@]/.test(str)) {
    str = `'${str}`;
  }
  if (str.includes(",") || str.includes('"') || str.includes("\n") || str.includes("\r")) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function RegistryPage({
  systems,
  loading,
  databaseConnected,
  busyAction,
  readOnly = false,
  filterPreset,
  onInspectSystem,
  onRunCrawl,
}: RegistryPageProps) {
  const [search, setSearch] = useState("");
  const [agentFilter, setAgentFilter] = useState<"all" | "agent" | "non_agent">("all");
  const [riskFilter, setRiskFilter] = useState<string>("all");
  const [euActFilter, setEuActFilter] = useState<string>("all");
  const [driftFilter, setDriftFilter] = useState<"all" | "drifted" | "in_sync">("all");
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [lifecycleFilter, setLifecycleFilter] = useState<"all" | "active" | "missing_in_aws">("active");
  const [excludeSelfDogfood, setExcludeSelfDogfood] = useState<boolean>(true);
  const [provenanceFilter, setProvenanceFilter] = useState<"all" | "s3" | "ssm" | "cloudwatch">("all");
  const [buFilter, setBuFilter] = useState<string>("all");
  const [serviceFilter, setServiceFilter] = useState<string>("all");
  const [aiiaFilter, setAiiaFilter] = useState<string>("all");
  const [sortKey, setSortKey] = useState<SortKey>("compliance_score");
  const [sortDir, setSortDir] = useState<SortDir>("asc");

  // Apply drill-down filter presets from OverviewPage (e.g., clicking S3, SSM, CW, Self-Dogfood, Config Drift, Missing AWS)
  useEffect(() => {
    if (!filterPreset) return;
    setSearch("");
    setAgentFilter("all");
    setRiskFilter("all");
    setEuActFilter("all");
    setBuFilter("all");
    setServiceFilter("all");
    setAiiaFilter("all");
    setDriftFilter(filterPreset.drift ?? "all");
    const nextSource = filterPreset.discoverySource ?? "all";
    const nextLifecycle =
      filterPreset.lifecycle ?? (nextSource === "self_dogfood" ? "all" : "active");
    setLifecycleFilter(nextLifecycle);
    setSourceFilter(nextSource);
    setExcludeSelfDogfood(
      filterPreset.excludeSelfDogfood ??
        (nextSource !== "self_dogfood" && nextLifecycle !== "missing_in_aws")
    );
    setProvenanceFilter(filterPreset.provenance ?? "all");
  }, [filterPreset]);

  const businessUnits = useMemo(
    () => Array.from(new Set(systems.map((s) => s.business_unit).filter(Boolean))).sort(),
    [systems]
  );

  const awsServices = useMemo(
    () => Array.from(new Set(systems.map((s) => s.aws_service).filter(Boolean))).sort(),
    [systems]
  );

  const euCategories = useMemo(
    () =>
      Array.from(
        new Set(
          systems
            .map((s) => s.eu_ai_act_category)
            .filter((v): v is string => Boolean(v))
        )
      ).sort(),
    [systems]
  );

  const discoverySources = useMemo(
    () =>
      Array.from(
        new Set(
          systems
            .map((s) => s.discovery_source)
            .filter((v): v is string => Boolean(v))
        )
      ).sort(),
    [systems]
  );

  const driftedCount = useMemo(
    () => systems.filter((s) => Boolean(s.config_drift_detected)).length,
    [systems]
  );

  const activeCount = useMemo(
    () =>
      systems.filter(
        (s) => s.lifecycle_status !== "missing_in_aws" && s.discovery_source !== "self_dogfood"
      ).length,
    [systems]
  );

  const selfDogfoodCount = useMemo(
    () => systems.filter((s) => s.discovery_source === "self_dogfood").length,
    [systems]
  );

  const missingCount = useMemo(
    () => systems.filter((s) => s.lifecycle_status === "missing_in_aws").length,
    [systems]
  );

  const hasActiveFilters =
    Boolean(search.trim()) ||
    agentFilter !== "all" ||
    riskFilter !== "all" ||
    euActFilter !== "all" ||
    driftFilter !== "all" ||
    sourceFilter !== "all" ||
    lifecycleFilter !== "active" ||
    !excludeSelfDogfood ||
    provenanceFilter !== "all" ||
    buFilter !== "all" ||
    serviceFilter !== "all" ||
    aiiaFilter !== "all";

  function resetFilters() {
    setSearch("");
    setAgentFilter("all");
    setRiskFilter("all");
    setEuActFilter("all");
    setDriftFilter("all");
    setSourceFilter("all");
    setLifecycleFilter("active");
    setExcludeSelfDogfood(true);
    setProvenanceFilter("all");
    setBuFilter("all");
    setServiceFilter("all");
    setAiiaFilter("all");
  }

  function toggleSort(key: SortKey) {
    if (sortKey === key) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDir(key === "compliance_score" || key === "name" ? "asc" : "desc");
    }
  }

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = systems.filter((s) => {
      const isMissing = s.lifecycle_status === "missing_in_aws";
      if (excludeSelfDogfood && s.discovery_source === "self_dogfood") return false;
      if (agentFilter === "agent" && !s.is_agent) return false;
      if (agentFilter === "non_agent" && s.is_agent) return false;
      if (riskFilter !== "all" && s.risk_tier !== riskFilter) return false;
      if (euActFilter !== "all" && (s.eu_ai_act_category || "") !== euActFilter) return false;
      if (driftFilter === "drifted" && !s.config_drift_detected) return false;
      if (driftFilter === "in_sync" && s.config_drift_detected) return false;
      if (sourceFilter !== "all" && (s.discovery_source || "") !== sourceFilter) return false;
      if (lifecycleFilter === "missing_in_aws" && !isMissing) return false;
      if (lifecycleFilter === "active" && isMissing) return false;
      if (provenanceFilter === "s3" && s.s3_artifact_uris.length === 0) return false;
      if (provenanceFilter === "ssm" && !s.ssm_parameter_arn) return false;
      if (provenanceFilter === "cloudwatch" && !s.cloudwatch_log_group) return false;
      if (buFilter !== "all" && s.business_unit !== buFilter) return false;
      if (serviceFilter !== "all" && s.aws_service !== serviceFilter) return false;
      if (
        aiiaFilter !== "all" &&
        (s.impact_assessment_status || "not_started").toLowerCase() !== aiiaFilter.toLowerCase()
      ) {
        return false;
      }
      if (q) {
        const hay = `${s.name} ${s.workload_key} ${s.business_unit} ${s.current_model} ${s.ai_type} ${s.aws_service} ${s.owner_email} ${s.eu_ai_act_category || ""} ${s.data_classification || ""} ${s.discovery_source || ""} ${s.drift_details || ""} ${s.evidence_hash || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const mult = sortDir === "asc" ? 1 : -1;
    return [...list].sort((a, b) => {
      if (sortKey === "name") return a.name.localeCompare(b.name) * mult;
      if (sortKey === "risk_tier") {
        return ((RISK_ORDER[a.risk_tier] || 0) - (RISK_ORDER[b.risk_tier] || 0)) * mult;
      }
      if (sortKey === "gaps") {
        return (a.compliance_gaps.length - b.compliance_gaps.length) * mult;
      }
      return (a.compliance_score - b.compliance_score) * mult;
    });
  }, [
    systems,
    search,
    agentFilter,
    riskFilter,
    euActFilter,
    driftFilter,
    sourceFilter,
    lifecycleFilter,
    excludeSelfDogfood,
    provenanceFilter,
    buFilter,
    serviceFilter,
    aiiaFilter,
    sortKey,
    sortDir,
  ]);

  function exportCsv() {
    const headers = [
      "Name",
      "Workload Key",
      "Classification",
      "AI Type",
      "Discovery Source",
      "Lifecycle Status",
      "Missing Since",
      "Evidence Hash",
      "Last Classified At",
      "Business Unit",
      "Owner Email",
      "AWS Service",
      "Current Model",
      "Recommended Model",
      "Est Savings %",
      "Risk Tier",
      "Risk Tier (Suggested)",
      "Risk Tier (Confirmed)",
      "Attested By",
      "EU AI Act Category",
      "Data Classification",
      "AIIA Status",
      "PII Exposure",
      "Guardrails Configured",
      "Config Drift Detected",
      "Drift Details",
      "SSM Parameter ARN",
      "CloudWatch Log Group",
      "Last CloudWatch Event",
      "ISO 42001 Score",
      "Controls Passing",
      "Compliance Gaps",
    ];
    const rows = filtered.map((s) => {
      const matrix = Object.values(s.iso42001_controls_matrix || {});
      const passed = matrix.filter(
        (c) => c.status.toLowerCase() === "pass" || c.status.toLowerCase() === "compliant"
      ).length;
      const controlsSummary = matrix.length > 0 ? `${passed}/${matrix.length}` : "";
      return [
        s.name,
        s.workload_key,
        s.is_agent ? "Agent" : "Non-Agent",
        s.ai_type,
        s.discovery_source || "",
        s.lifecycle_status,
        s.missing_since || "",
        s.evidence_hash || "",
        s.last_classified_at || "",
        s.business_unit,
        s.owner_email,
        s.aws_service,
        s.current_model,
        s.recommended_model,
        s.estimated_cost_savings_pct,
        s.risk_tier,
        s.risk_tier_suggested || s.risk_tier,
        s.risk_tier_confirmed || "",
        s.confirmed_by || "",
        s.eu_ai_act_category || "",
        s.data_classification || "",
        s.impact_assessment_status,
        s.pii_exposure ? "Yes" : "No",
        (s.guardrails_configured || []).join("; "),
        s.config_drift_detected ? "Yes" : "No",
        s.drift_details || "",
        s.ssm_parameter_arn || "",
        s.cloudwatch_log_group || "",
        s.last_cloudwatch_event_at || "",
        s.compliance_score,
        controlsSummary,
        s.compliance_gaps.length,
      ];
    });
    const csv = [headers, ...rows]
      .map((r) => r.map(escapeCsvCell).join(","))
      .join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `truvanai-iso42001-registry-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  }

  if (loading && systems.length === 0) {
    return (
      <div className="space-y-4 animate-pulse" role="status" aria-label="Loading AI registry">
        <div className="h-14 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)]" />
        <div className="h-96 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)]" />
      </div>
    );
  }

  if (systems.length === 0) {
    return (
      <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-8 text-center shadow-xs">
        <ShieldCheck
          className="mx-auto h-10 w-10 text-[var(--color-primary)] opacity-80"
          aria-hidden="true"
        />
        <h3 className="mt-3 text-base font-bold text-[var(--color-heading)]">
          ISO/IEC 42001 AI Registry Is Empty
        </h3>
        <p className="mx-auto mt-1.5 max-w-md text-xs text-[var(--color-muted-foreground)]">
          Run the AWS Discovery Crawler Agent to catalog your company&apos;s agents and non-agent AI
          systems with ISO 42001 Annex A compliance scoring.
        </p>
        {databaseConnected && !readOnly && (
          <button
            type="button"
            disabled={Boolean(busyAction)}
            onClick={onRunCrawl}
            className="mt-4 inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-[var(--color-primary)] px-4 py-2 text-xs font-semibold text-white hover:opacity-95 disabled:opacity-50"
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

  const ariaSortFor = (key: SortKey): "ascending" | "descending" | "none" =>
    sortKey === key ? (sortDir === "asc" ? "ascending" : "descending") : "none";

  const isActiveScope = lifecycleFilter === "active" && excludeSelfDogfood && sourceFilter === "all";
  const isMissingScope = lifecycleFilter === "missing_in_aws";
  const isSelfDogfoodScope = sourceFilter === "self_dogfood" && !excludeSelfDogfood;
  const isAllScope = lifecycleFilter === "all" && !excludeSelfDogfood && sourceFilter === "all";

  return (
    <div className="space-y-4">
      {/* Scope Switcher: Uniform Active Discovered vs Dedicated Missing-in-AWS & Self-Dogfood Sections */}
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <button
          type="button"
          onClick={() => {
            setLifecycleFilter("active");
            setExcludeSelfDogfood(true);
            setSourceFilter("all");
          }}
          className={`cursor-pointer rounded-lg border px-3 py-1.5 font-semibold transition-colors ${
            isActiveScope
              ? "border-[var(--color-primary)] bg-[var(--color-primary)] text-white"
              : "border-[var(--color-border)] bg-[var(--color-card)] text-[var(--color-heading)] hover:bg-[var(--color-muted)]"
          }`}
        >
          Active Discovered ({activeCount})
        </button>
        <button
          type="button"
          onClick={() => {
            setLifecycleFilter("missing_in_aws");
            setExcludeSelfDogfood(false);
            setSourceFilter("all");
          }}
          className={`cursor-pointer rounded-lg border px-3 py-1.5 font-semibold transition-colors ${
            isMissingScope
              ? "border-amber-500 bg-amber-500 text-white"
              : "border-[var(--color-border)] bg-[var(--color-card)] text-[var(--color-heading)] hover:bg-[var(--color-muted)]"
          }`}
        >
          Missing in AWS ({missingCount})
        </button>
        <button
          type="button"
          onClick={() => {
            setLifecycleFilter("all");
            setExcludeSelfDogfood(false);
            setSourceFilter("self_dogfood");
          }}
          className={`cursor-pointer rounded-lg border px-3 py-1.5 font-semibold transition-colors ${
            isSelfDogfoodScope
              ? "border-[var(--color-primary)] bg-[var(--color-primary)] text-white"
              : "border-[var(--color-border)] bg-[var(--color-card)] text-[var(--color-heading)] hover:bg-[var(--color-muted)]"
          }`}
        >
          Self-Dogfood ({selfDogfoodCount})
        </button>
        <button
          type="button"
          onClick={() => {
            setLifecycleFilter("all");
            setExcludeSelfDogfood(false);
            setSourceFilter("all");
          }}
          className={`cursor-pointer rounded-lg border px-3 py-1.5 font-semibold transition-colors ${
            isAllScope
              ? "border-[var(--color-primary)] bg-[var(--color-primary)] text-white"
              : "border-[var(--color-border)] bg-[var(--color-card)] text-[var(--color-heading)] hover:bg-[var(--color-muted)]"
          }`}
        >
          All Records ({systems.length})
        </button>
      </div>

      {/* Multi-Facet Filter Bar */}
      <div className="space-y-3 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-3.5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="relative min-w-[220px] flex-1">
            <Search
              className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-[var(--color-muted-foreground)]"
              aria-hidden="true"
            />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search AI system, model, AWS service, discovery source, owner..."
              aria-label="Search AI Registry"
              className="w-full rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] py-1.5 pr-3 pl-9 text-sm focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-mono-code tabular-nums text-[var(--color-muted-foreground)]">
              {filtered.length} / {isActiveScope ? activeCount : systems.length} systems
            </span>
            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetFilters}
                className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-semibold hover:bg-[var(--color-muted)]"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Reset
              </button>
            )}
            <button
              type="button"
              onClick={exportCsv}
              disabled={filtered.length === 0}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-semibold text-[var(--color-heading)] hover:bg-[var(--color-muted)] disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export CSV
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value as "all" | "agent" | "non_agent")}
            aria-label="Filter by Agentic Type"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
          >
            <option value="all">All Workloads ({isActiveScope ? activeCount : systems.length})</option>
            <option value="agent">Agents Only</option>
            <option value="non_agent">Non-Agents Only</option>
          </select>

          <select
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            aria-label="Filter by Risk Tier"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
          >
            <option value="all">All Risk Tiers</option>
            <option value="prohibited">Prohibited</option>
            <option value="high">High Risk</option>
            <option value="medium">Medium Risk</option>
            <option value="low">Low Risk</option>
          </select>

          {euCategories.length > 0 && (
            <select
              value={euActFilter}
              onChange={(e) => setEuActFilter(e.target.value)}
              aria-label="Filter by EU AI Act Category"
              className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
            >
              <option value="all">All EU AI Act Tiers</option>
              {euCategories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat.replace(/_/g, " ")}
                </option>
              ))}
            </select>
          )}

          {discoverySources.length > 0 && (
            <select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              aria-label="Filter by Discovery Source"
              className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
            >
              <option value="all">All Discovery Sources</option>
              {discoverySources.map((src) => (
                <option key={src} value={src}>
                  {src.replace(/_/g, " ")}
                </option>
              ))}
            </select>
          )}

          <select
            value={driftFilter}
            onChange={(e) => setDriftFilter(e.target.value as "all" | "drifted" | "in_sync")}
            aria-label="Filter by Config Drift"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
          >
            <option value="all">All Drift States</option>
            <option value="drifted">Config Drift ({driftedCount})</option>
            <option value="in_sync">In Sync Only</option>
          </select>

          <select
            value={lifecycleFilter}
            onChange={(e) =>
              setLifecycleFilter(e.target.value as "all" | "active" | "missing_in_aws")
            }
            aria-label="Filter by AWS Lifecycle State"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
          >
            <option value="all">All Lifecycle States</option>
            <option value="active">Active in AWS</option>
            <option value="missing_in_aws">Missing in AWS ({missingCount})</option>
          </select>

          <select
            value={provenanceFilter}
            onChange={(e) =>
              setProvenanceFilter(e.target.value as "all" | "s3" | "ssm" | "cloudwatch")
            }
            aria-label="Filter by AWS Provenance"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
          >
            <option value="all">All AWS Provenance</option>
            <option value="s3">S3 Artifacts</option>
            <option value="ssm">SSM Synced</option>
            <option value="cloudwatch">CloudWatch Logs</option>
          </select>

          <select
            value={buFilter}
            onChange={(e) => setBuFilter(e.target.value)}
            aria-label="Filter by Business Unit"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
          >
            <option value="all">All Business Units</option>
            {businessUnits.map((bu) => (
              <option key={bu} value={bu}>
                {bu}
              </option>
            ))}
          </select>

          <select
            value={serviceFilter}
            onChange={(e) => setServiceFilter(e.target.value)}
            aria-label="Filter by AWS Service"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
          >
            <option value="all">All AWS Services</option>
            {awsServices.map((svc) => (
              <option key={svc} value={svc}>
                {svc}
              </option>
            ))}
          </select>

          <select
            value={aiiaFilter}
            onChange={(e) => setAiiaFilter(e.target.value)}
            aria-label="Filter by AIIA Status"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium"
          >
            <option value="all">All AIIA Statuses</option>
            <option value="approved">AIIA Approved</option>
            <option value="in_progress">AIIA In Progress</option>
            <option value="not_started">AIIA Not Started</option>
          </select>
        </div>
      </div>

      {/* Enriched ISO 42001 Registry Table */}
      <div className="overflow-x-auto rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] shadow-xs">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-[var(--color-border)] bg-[var(--color-muted)]/60 text-[var(--color-muted-foreground)]">
              <th className="px-4 py-3 font-semibold" aria-sort={ariaSortFor("name")}>
                <button
                  type="button"
                  onClick={() => toggleSort("name")}
                  className="inline-flex cursor-pointer items-center gap-1 hover:text-[var(--color-foreground)]"
                >
                  AI System &amp; Discovery
                  <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                </button>
              </th>
              <th className="px-3 py-3 font-semibold">Type &amp; Data</th>
              <th className="px-3 py-3 font-semibold">Business Unit</th>
              <th className="px-3 py-3 font-semibold">Model &amp; AWS Sources</th>
              <th className="px-3 py-3 font-semibold" aria-sort={ariaSortFor("risk_tier")}>
                <button
                  type="button"
                  onClick={() => toggleSort("risk_tier")}
                  className="inline-flex cursor-pointer items-center gap-1 hover:text-[var(--color-foreground)]"
                >
                  Risk &amp; EU AI Act
                  <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                </button>
              </th>
              <th className="px-3 py-3 font-semibold">AIIA, Drift &amp; Lifecycle</th>
              <th className="px-3 py-3 font-semibold" aria-sort={ariaSortFor("compliance_score")}>
                <button
                  type="button"
                  onClick={() => toggleSort("compliance_score")}
                  className="inline-flex cursor-pointer items-center gap-1 hover:text-[var(--color-foreground)]"
                >
                  ISO 42001
                  <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                </button>
              </th>
              <th className="px-4 py-3 text-right font-semibold" aria-sort={ariaSortFor("gaps")}>
                <button
                  type="button"
                  onClick={() => toggleSort("gaps")}
                  className="inline-flex cursor-pointer items-center gap-1 hover:text-[var(--color-foreground)]"
                >
                  Gaps
                  <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                </button>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--color-border)]">
            {filtered.map((s) => {
              const matrixEntries = Object.values(s.iso42001_controls_matrix || {});
              const passedControls = matrixEntries.filter(
                (c) =>
                  c.status.toLowerCase() === "pass" || c.status.toLowerCase() === "compliant"
              ).length;

              return (
                <tr
                  key={s.system_id}
                  tabIndex={0}
                  role="button"
                  aria-label={`Inspect ISO 42001 registry details for ${s.name}`}
                  onClick={() => onInspectSystem(s)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onInspectSystem(s);
                    }
                  }}
                  className="cursor-pointer transition-colors hover:bg-[var(--color-muted)]/55 focus-visible:bg-[var(--color-muted)]/75 focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
                >
                  <td className="px-4 py-3">
                    <div className="font-semibold text-[var(--color-heading)]">{s.name}</div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono-code text-[11px] text-[var(--color-muted-foreground)]">
                      <span>
                        {s.ai_type} • {s.tools_connected.length} tools
                        {s.pii_exposure ? " • PII" : ""}
                      </span>
                      <DiscoverySourceBadge source={s.discovery_source} />
                    </div>
                  </td>
                  <td className="px-3 py-3">
                    <div className="flex flex-col items-start gap-1">
                      <AgentBadge isAgent={s.is_agent} />
                      <DataClassificationChip classification={s.data_classification} />
                    </div>
                  </td>
                  <td className="px-3 py-3">
                    <div className="font-medium">{s.business_unit}</div>
                    <div className="font-mono-code text-[10px] text-[var(--color-muted-foreground)]">
                      {s.owner_email}
                    </div>
                  </td>
                  <td className="px-3 py-3 font-mono-code">
                    <div className="font-medium">{s.current_model}</div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-[var(--color-muted-foreground)]">
                        {s.aws_service}
                      </span>
                      <AwsProvenancePills
                        hasS3={s.s3_artifact_uris.length > 0}
                        hasSsm={Boolean(s.ssm_parameter_arn)}
                        hasCloudWatch={Boolean(s.cloudwatch_log_group)}
                      />
                    </div>
                  </td>
                  <td className="px-3 py-3">
                    <div className="flex flex-col items-start gap-1">
                      <RiskBadge risk={s.risk_tier} />
                      <EuAiActBadge category={s.eu_ai_act_category} />
                    </div>
                  </td>
                  <td className="px-3 py-3">
                    <div className="flex flex-col items-start gap-1">
                      <AiiaStatusBadge status={s.impact_assessment_status} />
                      <ConfigDriftBadge drifted={s.config_drift_detected} />
                      <MissingInAwsBadge
                        lifecycleStatus={s.lifecycle_status}
                        missingSince={s.missing_since}
                      />
                    </div>
                  </td>
                  <td className="px-3 py-3">
                    <CompliancePill score={s.compliance_score} />
                    {matrixEntries.length > 0 && (
                      <div className="mt-1 font-mono-code text-[10px] tabular-nums text-[var(--color-muted-foreground)]">
                        {passedControls}/{matrixEntries.length} controls pass
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right font-mono-code font-semibold tabular-nums">
                    {s.compliance_gaps.length}
                  </td>
                </tr>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center">
                  <p className="text-xs text-[var(--color-muted-foreground)]">
                    No AI systems match your current filters.
                  </p>
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="mt-2 inline-flex cursor-pointer items-center gap-1 rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-3 py-1.5 text-xs font-semibold hover:bg-[var(--color-muted)]"
                  >
                    <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                    Reset Filters
                  </button>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
