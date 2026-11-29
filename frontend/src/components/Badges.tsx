import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Clock,
  CloudOff,
  Compass,
  Cpu,
  Database,
  FileWarning,
  GitCompareArrows,
  Lock,
  Radar,
  Radio,
  Scale,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

export function AgentBadge({ isAgent }: { isAgent: boolean }) {
  if (isAgent) {
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-blue-300 bg-blue-50 px-2.5 py-0.5 text-xs font-semibold text-blue-900 dark:border-blue-700 dark:bg-blue-950/70 dark:text-blue-200">
        <Bot className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        Agent
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-slate-300 bg-slate-100 px-2.5 py-0.5 text-xs font-semibold text-slate-700 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200">
      <Cpu className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      Non-Agent
    </span>
  );
}

export function RiskBadge({ risk }: { risk: string }) {
  const tier = (risk || "medium").toLowerCase();
  const styles: Record<string, string> = {
    low: "border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-200",
    medium:
      "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-700 dark:bg-amber-950/70 dark:text-amber-200",
    high: "border-red-300 bg-red-50 text-red-900 dark:border-red-700 dark:bg-red-950/70 dark:text-red-200",
    prohibited:
      "border-rose-500 bg-rose-100 text-rose-950 dark:border-rose-600 dark:bg-rose-950 dark:text-rose-200",
  };
  const Icon = tier === "low" ? ShieldCheck : tier === "medium" ? AlertTriangle : ShieldAlert;
  return (
    <span
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ${
        styles[tier] || styles.medium
      }`}
    >
      <Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
      {tier}
    </span>
  );
}

export function EuAiActBadge({ category }: { category?: string | null }) {
  if (!category) return null;
  const norm = category.toLowerCase().replace(/\s+/g, "_");
  const styles: Record<string, string> = {
    unacceptable:
      "border-rose-500 bg-rose-100 text-rose-950 dark:border-rose-600 dark:bg-rose-950 dark:text-rose-200",
    high_risk:
      "border-red-300 bg-red-50 text-red-900 dark:border-red-700 dark:bg-red-950/70 dark:text-red-200",
    limited_risk:
      "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-700 dark:bg-amber-950/70 dark:text-amber-200",
    minimal_risk:
      "border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-200",
    gpai: "border-indigo-300 bg-indigo-50 text-indigo-900 dark:border-indigo-700 dark:bg-indigo-950/70 dark:text-indigo-200",
  };
  const label = norm.replace(/_/g, " ");
  return (
    <span
      title={`EU AI Act classification: ${label}`}
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-semibold capitalize ${
        styles[norm] ||
        "border-slate-300 bg-slate-100 text-slate-800 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200"
      }`}
    >
      <Scale className="h-3 w-3 shrink-0" aria-hidden="true" />
      {label}
    </span>
  );
}

export function DataClassificationChip({ classification }: { classification?: string | null }) {
  if (!classification) return null;
  const norm = classification.toLowerCase().replace(/\s+/g, "_");
  const styles: Record<string, string> = {
    restricted:
      "border-red-300 bg-red-50/80 text-red-900 dark:border-red-800 dark:bg-red-950/60 dark:text-red-200",
    restricted_pii:
      "border-red-300 bg-red-50/80 text-red-900 dark:border-red-800 dark:bg-red-950/60 dark:text-red-200",
    pii_restricted:
      "border-red-300 bg-red-50/80 text-red-900 dark:border-red-800 dark:bg-red-950/60 dark:text-red-200",
    confidential:
      "border-amber-300 bg-amber-50/80 text-amber-900 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-200",
    internal:
      "border-blue-200 bg-blue-50/80 text-blue-900 dark:border-blue-800 dark:bg-blue-950/60 dark:text-blue-200",
    public:
      "border-emerald-200 bg-emerald-50/80 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200",
  };
  return (
    <span
      title={`Data classification: ${classification}`}
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 font-mono-code text-[10px] font-semibold uppercase ${
        styles[norm] ||
        "border-[var(--color-border)] bg-[var(--color-muted)] text-[var(--color-muted-foreground)]"
      }`}
    >
      <Lock className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
      {norm.replace(/_/g, " ")}
    </span>
  );
}

export function DiscoverySourceBadge({ source }: { source?: string | null }) {
  if (!source) return null;
  const norm = source.toLowerCase();
  const map: Record<
    string,
    { label: string; style: string; Icon: typeof Database }
  > = {
    s3_manifest: {
      label: "S3 Manifest",
      style:
        "border-slate-300 bg-slate-50 text-slate-800 dark:border-slate-600 dark:bg-slate-800/80 dark:text-slate-200",
      Icon: Database,
    },
    live_aws_api: {
      label: "Wild AWS API",
      style:
        "border-indigo-300 bg-indigo-50 text-indigo-900 dark:border-indigo-700 dark:bg-indigo-950/70 dark:text-indigo-200",
      Icon: Compass,
    },
    ssm_orphan: {
      label: "SSM Orphan",
      style:
        "border-amber-400 bg-amber-50 text-amber-950 dark:border-amber-700 dark:bg-amber-950/70 dark:text-amber-200",
      Icon: Settings2,
    },
    cloudwatch_orphan: {
      label: "CW Orphan",
      style:
        "border-amber-400 bg-amber-50 text-amber-950 dark:border-amber-700 dark:bg-amber-950/70 dark:text-amber-200",
      Icon: Radio,
    },
    self_dogfood: {
      label: "Self-Dogfood",
      style:
        "border-cyan-300 bg-cyan-50 text-cyan-950 dark:border-cyan-700 dark:bg-cyan-950/70 dark:text-cyan-200",
      Icon: Radar,
    },
  };
  const cfg = map[norm] || {
    label: norm.replace(/_/g, " "),
    style:
      "border-[var(--color-border)] bg-[var(--color-muted)] text-[var(--color-muted-foreground)]",
    Icon: Compass,
  };
  const Icon = cfg.Icon;
  return (
    <span
      title={`Discovery provenance: ${cfg.label}`}
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 font-mono-code text-[10px] font-semibold ${cfg.style}`}
    >
      <Icon className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
      {cfg.label}
    </span>
  );
}

export function MissingInAwsBadge({
  lifecycleStatus,
  missingSince,
}: {
  lifecycleStatus?: string | null;
  missingSince?: string | null;
}) {
  const isMissing = lifecycleStatus === "missing_in_aws" || Boolean(missingSince);
  if (!isMissing) return null;
  return (
    <span
      title={
        missingSince
          ? `Not observed in AWS since ${missingSince}`
          : "Workload not observed in latest AWS discovery scan"
      }
      className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-amber-500 bg-amber-100 px-2 py-0.5 text-[11px] font-bold text-amber-950 dark:border-amber-600 dark:bg-amber-950/80 dark:text-amber-200"
    >
      <CloudOff className="h-3 w-3 shrink-0" aria-hidden="true" />
      Missing in AWS
    </span>
  );
}

export function ConfigDriftBadge({
  drifted,
  showInSync = false,
}: {
  drifted?: boolean;
  showInSync?: boolean;
}) {
  if (drifted) {
    return (
      <span
        title="SSM Parameter Store configuration diverges from S3 deployed manifest"
        className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-rose-400 bg-rose-50 px-2 py-0.5 text-[11px] font-bold text-rose-900 dark:border-rose-700 dark:bg-rose-950/80 dark:text-rose-200"
      >
        <GitCompareArrows className="h-3 w-3 shrink-0" aria-hidden="true" />
        Config Drift
      </span>
    );
  }
  if (!showInSync) return null;
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-emerald-200 bg-emerald-50/70 px-2 py-0.5 text-[11px] font-medium text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-300">
      <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
      In Sync
    </span>
  );
}

export function AwsProvenancePills({
  hasS3,
  hasSsm,
  hasCloudWatch,
}: {
  hasS3: boolean;
  hasSsm: boolean;
  hasCloudWatch: boolean;
}) {
  const pill = (active: boolean, label: string, title: string, Icon: typeof Database) => (
    <span
      title={title}
      aria-label={title}
      className={`inline-flex items-center gap-0.5 rounded border px-1.5 py-0.5 font-mono-code text-[10px] font-semibold ${
        active
          ? "border-blue-300 bg-blue-50 text-blue-900 dark:border-blue-700 dark:bg-blue-950/70 dark:text-blue-200"
          : "border-[var(--color-border)] bg-[var(--color-background)] text-[var(--color-muted-foreground)] opacity-45"
      }`}
    >
      <Icon className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
      {label}
    </span>
  );

  return (
    <div className="inline-flex items-center gap-1">
      {pill(hasS3, "S3", hasS3 ? "S3 artifacts synced" : "No S3 artifacts", Database)}
      {pill(hasSsm, "SSM", hasSsm ? "SSM Parameter Store synced" : "No SSM parameter", Settings2)}
      {pill(
        hasCloudWatch,
        "CW",
        hasCloudWatch ? "CloudWatch Logs active" : "No CloudWatch log group",
        Radio
      )}
    </div>
  );
}

export function AiiaStatusBadge({ status }: { status: string }) {
  const normalized = (status || "not_started").toLowerCase();
  if (normalized === "approved") {
    return (
      <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-mono-code text-[11px] font-semibold uppercase text-emerald-900 dark:border-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-200">
        <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
        Approved
      </span>
    );
  }
  if (normalized === "in_progress") {
    return (
      <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-amber-300 bg-amber-50 px-2 py-0.5 font-mono-code text-[11px] font-semibold uppercase text-amber-900 dark:border-amber-700 dark:bg-amber-950/70 dark:text-amber-200">
        <Clock className="h-3 w-3 shrink-0" aria-hidden="true" />
        In Progress
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-red-300 bg-red-50 px-2 py-0.5 font-mono-code text-[11px] font-semibold uppercase text-red-900 dark:border-red-700 dark:bg-red-950/70 dark:text-red-200">
      <FileWarning className="h-3 w-3 shrink-0" aria-hidden="true" />
      {normalized.replace(/_/g, " ")}
    </span>
  );
}

export function AnomalyBadge({ flag }: { flag: string }) {
  if (!flag || flag === "none") {
    return (
      <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200">
        <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
        Normal
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-red-300 bg-red-50 px-2 py-0.5 text-xs font-semibold text-red-900 dark:border-red-700 dark:bg-red-950/70 dark:text-red-200">
      <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
      {flag.replace(/_/g, " ")}
    </span>
  );
}

export function CompliancePill({ score }: { score: number }) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const colorClass =
    clamped >= 85
      ? "text-emerald-700 dark:text-emerald-300"
      : clamped >= 65
        ? "text-amber-700 dark:text-amber-300"
        : "text-red-700 dark:text-red-300";
  const barColor =
    clamped >= 85
      ? "bg-emerald-600 dark:bg-emerald-400"
      : clamped >= 65
        ? "bg-amber-500 dark:bg-amber-400"
        : "bg-red-600 dark:bg-red-400";
  return (
    <div
      className="flex items-center gap-2"
      aria-label={`ISO 42001 compliance score ${clamped} percent`}
    >
      <div className="h-2 w-16 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-700">
        <div className={`h-full ${barColor}`} style={{ width: `${Math.max(4, clamped)}%` }} />
      </div>
      <span className={`font-mono-code text-xs font-semibold tabular-nums ${colorClass}`}>
        {clamped}%
      </span>
    </div>
  );
}

export function SourceChip({
  source,
  confirmed = false,
}: {
  source: string;
  confirmed?: boolean;
}) {
  if (confirmed) {
    return (
      <span
        title="Risk classification reviewed and attested by a human operator"
        className="inline-flex items-center gap-1 whitespace-nowrap rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-900 dark:border-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-200"
      >
        <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
        Human Attested
      </span>
    );
  }
  const isGemini = source === "gemini";
  return (
    <span
      title={
        isGemini
          ? "Preliminary AI-suggested classification — not yet human-attested"
          : "Rule-based heuristic classification — not yet human-attested"
      }
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded border px-2 py-0.5 text-[11px] font-medium ${
        isGemini
          ? "border-blue-300 bg-blue-50 text-blue-900 dark:border-blue-700 dark:bg-blue-950/60 dark:text-blue-200"
          : "border-[var(--color-border)] bg-[var(--color-muted)] text-[var(--color-muted-foreground)]"
      }`}
    >
      <Sparkles className="h-3 w-3 shrink-0 text-[var(--color-accent)]" aria-hidden="true" />
      {isGemini ? "AI-Suggested (Unreviewed)" : "Heuristic Engine"}
    </span>
  );
}
