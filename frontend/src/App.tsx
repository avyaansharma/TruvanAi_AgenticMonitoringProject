import {
  Activity,
  AlertCircle,
  CheckCircle2,
  Database,
  Eye,
  KeyRound,
  LayoutDashboard,
  Moon,
  Radar,
  RefreshCw,
  RotateCw,
  ShieldCheck,
  Sparkles,
  Sun,
  X,
} from "lucide-react";
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  api,
  getStoredAuthToken,
  getViewOnlyMode,
  setStoredAuthToken,
  setViewOnlyMode,
} from "./api";
import { DashboardSkeleton } from "./components/ChartHelpers";
import type { TestEventPreset } from "./components/EventBridgeFeed";
import { RegistryDrawer } from "./components/RegistryDrawer";
import type {
  AttestationPayload,
  DetectionQualityResponse,
  GovernanceEvent,
  HealthResponse,
  OverviewResponse,
  RecommendationsResponse,
  RegistryFilterPreset,
  RegistrySystem,
  TabId,
  TelemetryMetricsResponse,
  TraceGroup,
} from "./types";

const OverviewPage = lazy(() =>
  import("./pages/OverviewPage").then((m) => ({ default: m.OverviewPage }))
);
const RegistryPage = lazy(() =>
  import("./pages/RegistryPage").then((m) => ({ default: m.RegistryPage }))
);
const ObservabilityPage = lazy(() =>
  import("./pages/ObservabilityPage").then((m) => ({ default: m.ObservabilityPage }))
);
const RecommendationsPage = lazy(() =>
  import("./pages/RecommendationsPage").then((m) => ({ default: m.RecommendationsPage }))
);

const VALID_TABS: TabId[] = ["overview", "registry", "observability", "recommendations"];

function getInitialTab(): TabId {
  const hash = window.location.hash.replace("#", "") as TabId;
  return VALID_TABS.includes(hash) ? hash : "overview";
}

function getInitialDark(): boolean {
  try {
    const stored = localStorage.getItem("truvanai-theme");
    if (stored === "dark") return true;
    if (stored === "light") return false;
  } catch {
    // Ignore storage access errors
  }
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
}

interface BannerState {
  kind: "success" | "error" | "info";
  message: string;
}

interface AuthErrorState {
  status: 401 | 403;
  message: string;
}

function buildSimulatedEventBridgeEnvelope(
  preset: TestEventPreset,
  region: string
): Record<string, unknown> {
  const nowIso = new Date().toISOString();
  if (preset === "put_parameter") {
    return {
      source: "aws.ssm",
      "detail-type": "AWS API Call via CloudTrail",
      region,
      account: "000000000000",
      time: nowIso,
      detail: {
        eventSource: "ssm.amazonaws.com",
        eventName: "PutParameter",
        awsRegion: region,
        eventTime: nowIso,
        userIdentity: {
          arn: "arn:aws:iam::000000000000:user/platform-ops",
        },
        requestParameters: {
          name: "/truvanai/ai-workloads/secops-incident-responder/config",
          type: "String",
          value: JSON.stringify({
            current_model: "claude-3-opus",
            iam_permission_scope: "admin_write",
            monitoring_enabled: true,
          }),
        },
        responseElements: {
          version: 4,
          tier: "Standard",
        },
      },
    };
  }

  return {
    source: "aws.bedrock",
    "detail-type": "AWS API Call via CloudTrail",
    region,
    account: "000000000000",
    time: nowIso,
    detail: {
      eventSource: "bedrock.amazonaws.com",
      eventName: "CreateAgent",
      awsRegion: region,
      eventTime: nowIso,
      userIdentity: {
        arn: "arn:aws:iam::000000000000:user/ai-engineer-demo",
      },
      requestParameters: {
        agentName: "ProcurementQuoteAgent",
        foundationModel: "anthropic.claude-3-5-sonnet-20241022-v2:0",
        instruction:
          "Autonomous procurement agent that evaluates vendor quotes, checks budget limits, and submits purchase orders via ERP tool calls.",
      },
      responseElements: {
        agent: {
          agentId: "AGPROC9941",
          agentName: "ProcurementQuoteAgent",
          agentArn: `arn:aws:bedrock:${region}:000000000000:agent/AGPROC9941`,
          foundationModel: "anthropic.claude-3-5-sonnet-20241022-v2:0",
        },
      },
    },
  };
}

export function App() {
  const [tab, setTab] = useState<TabId>(getInitialTab);
  const [dark, setDark] = useState<boolean>(getInitialDark);
  const [loading, setLoading] = useState<boolean>(true);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [registry, setRegistry] = useState<RegistrySystem[]>([]);
  const [traces, setTraces] = useState<TraceGroup[]>([]);
  const [metrics, setMetrics] = useState<TelemetryMetricsResponse | null>(null);
  const [recs, setRecs] = useState<RecommendationsResponse | null>(null);
  const [events, setEvents] = useState<GovernanceEvent[]>([]);
  const [detectionQuality, setDetectionQuality] = useState<DetectionQualityResponse | null>(null);
  const [traceAgentFilter, setTraceAgentFilter] = useState("");
  const [registryFilterPreset, setRegistryFilterPreset] =
    useState<RegistryFilterPreset | null>(null);
  const [inspectedSystemId, setInspectedSystemId] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string>("");
  const [jobProgress, setJobProgress] = useState<string>("");
  const [banner, setBanner] = useState<BannerState | null>(null);
  const [authError, setAuthError] = useState<AuthErrorState | null>(null);
  const [tokenInput, setTokenInput] = useState<string>(() => getStoredAuthToken() ?? "");
  const [viewOnly, setViewOnly] = useState<boolean>(
    () => getViewOnlyMode() && !getStoredAuthToken()
  );
  const actionAbortRef = useRef<AbortController | null>(null);

  const handleApiAuthError = useCallback((err: unknown): boolean => {
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
      setAuthError({
        status: err.status,
        message: err.message,
      });
      return true;
    }
    return false;
  }, []);

  const handleCancelAction = useCallback(() => {
    actionAbortRef.current?.abort();
  }, []);

  // Derive open drawer system directly from live registry so Crawl / EventBridge refreshes update it immediately
  const inspectedSystem = useMemo(
    () => registry.find((s) => s.system_id === inspectedSystemId) || null,
    [registry, inspectedSystemId]
  );

  const navigateTab = useCallback((next: TabId) => {
    setRegistryFilterPreset(null);
    if (next !== "observability") {
      setTraceAgentFilter("");
    }
    setTab(next);
    if (window.location.hash !== `#${next}`) {
      window.history.replaceState(null, "", `#${next}`);
    }
  }, []);

  useEffect(() => {
    function onHashChange() {
      const hash = window.location.hash.replace("#", "") as TabId;
      if (VALID_TABS.includes(hash)) {
        setTab(hash);
      }
    }
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const loadAll = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    try {
      const h = await api.health(signal);
      setHealth(h);
      if (!h.database_connected) {
        return;
      }
      const traceParams = new URLSearchParams({ limit: "200" });
      const [ov, reg, tr, met, rc, evs, dq] = await Promise.all([
        api.overview(signal),
        api.registry(undefined, signal),
        api.traces(traceParams, signal),
        api.telemetryMetrics(signal),
        api.recommendations(signal),
        api.recentEvents(20, signal).catch(() => [] as GovernanceEvent[]),
        api.detectionQuality(signal).catch(() => null),
      ]);
      setOverview(ov);
      setRegistry(reg);
      setTraces(tr);
      setMetrics(met);
      setRecs(rc);
      setEvents(evs);
      setDetectionQuality(dq);
      setAuthError(null);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return;
      }
      if (handleApiAuthError(err)) {
        return;
      }
      setBanner({
        kind: "error",
        message: err instanceof Error ? err.message : "Failed to connect to backend API",
      });
    } finally {
      if (!signal?.aborted) {
        setLoading(false);
      }
    }
  }, [handleApiAuthError]);

  useEffect(() => {
    const controller = new AbortController();
    void loadAll(controller.signal);
    return () => controller.abort();
  }, [loadAll]);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    try {
      localStorage.setItem("truvanai-theme", dark ? "dark" : "light");
    } catch {
      // Ignore storage access errors
    }
  }, [dark]);

  const refreshTargets = useCallback(
    async (
      targets: Array<
        "health" | "overview" | "registry" | "traces" | "metrics" | "recommendations" | "events" | "detectionQuality"
      >
    ) => {
      const traceParams = new URLSearchParams({ limit: "200" });
      const tasks: Promise<void>[] = [];
      if (targets.includes("health")) {
        tasks.push(api.health().then((h) => setHealth(h)));
      }
      if (targets.includes("overview")) {
        tasks.push(api.overview().then((ov) => setOverview(ov)));
      }
      if (targets.includes("registry")) {
        tasks.push(api.registry().then((reg) => setRegistry(reg)));
      }
      if (targets.includes("traces")) {
        tasks.push(api.traces(traceParams).then((tr) => setTraces(tr)));
      }
      if (targets.includes("metrics")) {
        tasks.push(api.telemetryMetrics().then((met) => setMetrics(met)));
      }
      if (targets.includes("recommendations")) {
        tasks.push(api.recommendations().then((rc) => setRecs(rc)));
      }
      if (targets.includes("events")) {
        tasks.push(
          api
            .recentEvents(20)
            .catch(() => [] as GovernanceEvent[])
            .then((evs) => setEvents(evs))
        );
      }
      if (targets.includes("detectionQuality")) {
        tasks.push(
          api
            .detectionQuality()
            .catch(() => null)
            .then((dq) => setDetectionQuality(dq))
        );
      }
      await Promise.all(tasks);
    },
    []
  );

  const handleEnterViewOnly = useCallback(() => {
    setTokenInput("");
    setStoredAuthToken(null);
    setViewOnlyMode(true);
    setViewOnly(true);
    setAuthError(null);
    setBanner(null);
    void loadAll();
  }, [loadAll]);

  const handleExitViewOnlyToSignIn = useCallback(() => {
    setViewOnlyMode(false);
    setViewOnly(false);
    setAuthError({
      status: 401,
      message:
        "Enter a Bearer JWT token for full operator/admin access, or continue in View Only mode.",
    });
  }, []);

  async function handleAction(kind: "seed" | "crawl" | "force_crawl" | "observe") {
    if (viewOnly) {
      return;
    }
    actionAbortRef.current?.abort();
    const controller = new AbortController();
    actionAbortRef.current = controller;
    setBusyAction(kind);
    setJobProgress("");
    setBanner(null);
    try {
      if (kind === "seed") {
        const res = await api.seedAws();
        const ssmCount =
          typeof res.ssm_params_written === "number"
            ? res.ssm_params_written
            : typeof res.ssm_parameters_written === "number"
              ? res.ssm_parameters_written
              : null;
        const cwCount =
          typeof res.cloudwatch_streams_written === "number"
            ? res.cloudwatch_streams_written
            : typeof res.cloudwatch_log_groups_created === "number"
              ? res.cloudwatch_log_groups_created
              : null;
        const ssmPart = ssmCount !== null ? `, ${ssmCount} SSM params` : "";
        const cwPart = cwCount !== null ? `, ${cwCount} CW log streams` : "";
        setBanner({
          kind: "success",
          message: `AWS estate seeded in ${String(res.aws_region)} (${String(res.s3_objects_written)} S3 objects${ssmPart}${cwPart}).`,
        });
        await refreshTargets(["health"]);
      } else if (kind === "crawl" || kind === "force_crawl") {
        const force = kind === "force_crawl";
        const label = force ? "Full re-audit" : "Incremental crawl";
        const res = await api.runCrawl(force, {
          signal: controller.signal,
          onStatus: (job) => {
            if (job.status === "queued") {
              setJobProgress("Queued...");
              setBanner({ kind: "info", message: `${label} queued (job ${job.job_id.slice(0, 8)})...` });
            } else if (job.status === "running") {
              setJobProgress("Running...");
              setBanner({ kind: "info", message: `${label} running (job ${job.job_id.slice(0, 8)})...` });
            }
          },
        });
        const durSec =
          typeof res.crawl_duration_ms === "number"
            ? ` in ${(res.crawl_duration_ms / 1000).toFixed(1)}s`
            : "";
        const hasCacheStats =
          typeof res.cached_count === "number" && typeof res.gemini_calls_made === "number";
        const efficiencyPart = hasCacheStats
          ? ` — ${res.cached_count} cached, ${res.reclassified_count ?? 0} reclassified (${res.gemini_calls_made} Gemini call${res.gemini_calls_made === 1 ? "" : "s"})`
          : ` (${String(res.agents_count ?? 0)} agents, ${String(res.non_agents_count ?? 0)} non-agents)`;
        setBanner({
          kind: "success",
          message: `${label} completed${durSec} — ${String(res.discovered_count ?? 0)} systems${efficiencyPart}.`,
        });
        await refreshTargets([
          "overview",
          "registry",
          "recommendations",
          "traces",
          "metrics",
          "events",
          "detectionQuality",
        ]);
      } else {
        const res = await api.runObserve(false, {
          signal: controller.signal,
          onStatus: (job) => {
            if (job.status === "queued") {
              setJobProgress("Queued...");
              setBanner({
                kind: "info",
                message: `Observability sync queued (job ${job.job_id.slice(0, 8)})...`,
              });
            } else if (job.status === "running") {
              setJobProgress("Running...");
              setBanner({
                kind: "info",
                message: `Observability sync running (job ${job.job_id.slice(0, 8)})...`,
              });
            }
          },
        });
        setBanner({
          kind: "success",
          message: `Observability sync ingested ${String(res.spans_ingested)} OTel spans (${String(res.anomalies_detected)} anomalies flagged).`,
        });
        await refreshTargets(["overview", "registry", "recommendations", "traces", "metrics", "events"]);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        setBanner({
          kind: "info",
          message: "Background action cancelled.",
        });
        return;
      }
      if (handleApiAuthError(err)) {
        return;
      }
      setBanner({
        kind: "error",
        message: err instanceof Error ? err.message : "Action failed",
      });
    } finally {
      if (actionAbortRef.current === controller) {
        actionAbortRef.current = null;
      }
      setJobProgress("");
      setBusyAction("");
    }
  }

  async function handleTriggerTestEvent(preset: TestEventPreset) {
    if (viewOnly) {
      return;
    }
    setBusyAction("eventbridge");
    setBanner(null);
    try {
      const region = health?.aws_region || "ap-southeast-2";
      const payload = buildSimulatedEventBridgeEnvelope(preset, region);
      const res = await api.sendEventBridgeEvent(payload);
      const eventObj = (res.event as Record<string, unknown> | undefined) || res;
      const eventName = String(eventObj.event_name || (preset === "create_agent" ? "CreateAgent" : "PutParameter"));
      const resourceKey = String(eventObj.resource_key || "");
      const actionTaken = String(eventObj.action_taken || "processed");
      setBanner({
        kind: "success",
        message: `EventBridge ${eventName} processed for ${resourceKey || "AWS resource"} (${actionTaken}) — ISO 42001 registry & OTel trace updated live.`,
      });
      await refreshTargets(["overview", "registry", "recommendations", "traces", "metrics", "events"]);
    } catch (err) {
      if (handleApiAuthError(err)) {
        return;
      }
      setBanner({
        kind: "error",
        message: err instanceof Error ? err.message : "EventBridge trigger failed",
      });
    } finally {
      setBusyAction("");
    }
  }

  const handleAttestSystem = useCallback(
    async (systemId: string, payload: AttestationPayload) => {
      if (viewOnly) {
        return;
      }
      try {
        const updated = await api.attestSystem(systemId, payload);
        setBanner({
          kind: "success",
          message: `Human attestation saved for ${updated.name}: risk tier confirmed as '${updated.risk_tier_confirmed || updated.risk_tier}'.`,
        });
        await refreshTargets(["overview", "registry", "recommendations", "traces", "metrics", "events"]);
      } catch (err) {
        handleApiAuthError(err);
        const msg = err instanceof Error ? err.message : "Failed to save attestation";
        setBanner({ kind: "error", message: msg });
        throw err;
      }
    },
    [handleApiAuthError, refreshTargets, viewOnly]
  );

  const handleSelectTraceAgent = useCallback(
    (agentName: string) => {
      setTraceAgentFilter(agentName);
      navigateTab("observability");
    },
    [navigateTab]
  );

  const handleNavigateRegistryWithFilter = useCallback(
    (preset: Omit<RegistryFilterPreset, "token">) => {
      const nextSource = preset.discoverySource ?? "all";
      const nextLifecycle =
        preset.lifecycle ?? (nextSource === "self_dogfood" ? "all" : "active");
      setRegistryFilterPreset({
        drift: preset.drift ?? "all",
        lifecycle: nextLifecycle,
        discoverySource: nextSource,
        provenance: preset.provenance ?? "all",
        excludeSelfDogfood:
          preset.excludeSelfDogfood ??
          (nextSource !== "self_dogfood" && nextLifecycle !== "missing_in_aws"),
        token: Date.now(),
      });
      setTab("registry");
      if (window.location.hash !== "#registry") {
        window.history.replaceState(null, "", "#registry");
      }
    },
    []
  );

  const dbConnected = Boolean(health?.database_connected);
  const awsRegion = health?.aws_region || "ap-southeast-2";
  const anomalyCount = overview?.kpis.total_anomalies ?? 0;
  const optimizableCount = recs?.optimizable_systems ?? 0;
  const activeRegistry = useMemo(
    () =>
      registry.filter(
        (r) => r.lifecycle_status !== "missing_in_aws" && r.discovery_source !== "self_dogfood"
      ),
    [registry]
  );
  const geminiVerifiedCount = activeRegistry.filter(
    (r) => r.classification_source === "gemini"
  ).length;
  const geminiStatus = !health?.gemini_configured
    ? { label: "FALLBACK", tone: "text-amber-600 dark:text-amber-400" }
    : activeRegistry.length > 0 && geminiVerifiedCount === 0
      ? { label: "FALLBACK", tone: "text-amber-600 dark:text-amber-400" }
      : activeRegistry.length > 0 && geminiVerifiedCount < activeRegistry.length
        ? { label: "PARTIAL", tone: "text-amber-600 dark:text-amber-400" }
        : { label: "ACTIVE", tone: "text-emerald-600 dark:text-emerald-400" };

  const navItems: {
    id: TabId;
    label: string;
    icon: typeof LayoutDashboard;
    badge?: string;
    badgeTone?: "neutral" | "danger" | "accent";
  }[] = [
      { id: "overview", label: "Executive Overview", icon: LayoutDashboard },
      {
        id: "registry",
        label: "AI Registry (ISO 42001)",
        icon: ShieldCheck,
        badge: activeRegistry.length > 0 ? String(activeRegistry.length) : undefined,
        badgeTone: "neutral",
      },
      {
        id: "observability",
        label: "OTel Agent Traces",
        icon: Activity,
        badge: anomalyCount > 0 ? String(anomalyCount) : undefined,
        badgeTone: "danger",
      },
      {
        id: "recommendations",
        label: "Model-Fit Optimizer",
        icon: Sparkles,
        badge: optimizableCount > 0 ? String(optimizableCount) : undefined,
        badgeTone: "accent",
      },
    ];

  return (
    <div className="min-h-screen bg-[var(--color-background)] text-[var(--color-foreground)]">
      {/* Skip to Main Content (WCAG 2.2 Keyboard Navigation) */}
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-lg focus:bg-[var(--color-primary)] focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-white"
      >
        Skip to main content
      </a>

      <div className="mx-auto flex max-w-[1600px] flex-col lg:flex-row">
        {/* Sidebar */}
        <aside className="border-b border-[var(--color-border)] bg-[var(--color-card)] p-4 lg:min-h-screen lg:w-64 lg:shrink-0 lg:border-r lg:border-b-0">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-[var(--color-primary)] text-white">
                <Radar className="h-5 w-5" aria-hidden="true" />
              </div>
              <div>
                <h1 className="text-base font-bold tracking-tight text-[var(--color-heading)]">
                  TruvanAI
                </h1>
                <p className="text-[11px] text-[var(--color-muted-foreground)]">
                  ISO 42001 &amp; OTel Control
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setDark((d) => !d)}
              aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
              title={dark ? "Switch to light mode" : "Switch to dark mode"}
              className="cursor-pointer rounded-lg border border-[var(--color-border)] p-2 text-[var(--color-muted-foreground)] transition-colors hover:bg-[var(--color-muted)] hover:text-[var(--color-foreground)] focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
            >
              {dark ? (
                <Sun className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Moon className="h-4 w-4" aria-hidden="true" />
              )}
            </button>
          </div>

          <nav
            className="mt-4 flex gap-1 overflow-x-auto pb-1 lg:mt-5 lg:flex-col lg:space-y-1 lg:overflow-visible lg:pb-0"
            aria-label="Primary dashboard navigation"
          >
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              const badgeClass = active
                ? "bg-white/20 text-white"
                : item.badgeTone === "danger"
                  ? "bg-red-100 text-red-800 dark:bg-red-950/80 dark:text-red-200"
                  : item.badgeTone === "accent"
                    ? "bg-amber-100 text-amber-900 dark:bg-amber-950/80 dark:text-amber-200"
                    : "bg-[var(--color-muted)] text-[var(--color-muted-foreground)]";

              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => navigateTab(item.id)}
                  aria-current={active ? "page" : undefined}
                  className={`flex shrink-0 cursor-pointer items-center justify-between gap-2 rounded-lg px-3 py-2 text-left text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-[var(--color-primary)] lg:w-full ${active
                    ? "bg-[var(--color-primary)] text-[var(--color-on-primary)]"
                    : "text-[var(--color-muted-foreground)] hover:bg-[var(--color-muted)] hover:text-[var(--color-foreground)]"
                    }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span className="whitespace-nowrap">{item.label}</span>
                  </span>
                  {item.badge && (
                    <span
                      className={`rounded-full px-1.5 py-0.5 font-mono-code text-[10px] font-bold tabular-nums ${badgeClass}`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Environment Status Pills */}
          <div className="mt-5 hidden space-y-2 rounded-xl border border-[var(--color-border)] bg-[var(--color-background)] p-3 text-xs lg:block">
            <div className="flex items-center justify-between">
              <span className="font-semibold uppercase text-[var(--color-muted-foreground)]">
                System Connectors
              </span>
              <button
                type="button"
                onClick={() => void loadAll()}
                disabled={loading}
                aria-label="Refresh dashboard data"
                title="Refresh data"
                className="cursor-pointer rounded p-1 text-[var(--color-muted-foreground)] hover:bg-[var(--color-muted)] hover:text-[var(--color-foreground)] disabled:opacity-50"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
              </button>
            </div>
            <div className="flex items-center justify-between">
              <span>PostgreSQL 19</span>
              <span
                className={`font-mono-code font-semibold ${health?.database_connected
                  ? "text-emerald-600 dark:text-emerald-400"
                  : "text-red-600 dark:text-red-400"
                  }`}
              >
                {health ? (health.database_connected ? "ONLINE" : "SETUP NEEDED") : "CHECKING"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span>AWS Region</span>
              <span className="font-mono-code font-semibold">{awsRegion}</span>
            </div>
            <div className="flex items-center justify-between">
              <span>Gemini Classifier</span>
              <span className={`font-mono-code font-semibold ${geminiStatus.tone}`}>
                {geminiStatus.label}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span>EventBridge Feed</span>
              <span className="font-mono-code font-semibold tabular-nums text-[var(--color-heading)]">
                {overview?.kpis.recent_eventbridge_events_count ?? events.length} events
              </span>
            </div>
            {health?.gemini_model && (
              <div className="border-t border-[var(--color-border)] pt-1.5 font-mono-code text-[10px] text-[var(--color-muted-foreground)]">
                <div>Model: {health.gemini_model}</div>
                {registry.length > 0 && (
                  <div className="mt-0.5 tabular-nums">
                    AI-Suggested: {geminiVerifiedCount}/{registry.length} via Gemini
                  </div>
                )}
              </div>
            )}
          </div>
        </aside>

        {/* Main Workspace */}
        <main id="main-content" className="min-w-0 flex-1 p-4 sm:p-6">
          <header className="mb-5 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-lg font-bold text-[var(--color-heading)]">
                {navItems.find((n) => n.id === tab)?.label}
              </h2>
              <p className="text-xs text-[var(--color-muted-foreground)]">
                AWS AI Discovery, ISO/IEC 42001 Compliance &amp; OpenTelemetry GenAI Behavioral
                Telemetry
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {viewOnly && (
                <>
                  <span
                    className="inline-flex items-center gap-1.5 rounded-lg border border-sky-300 bg-sky-50 px-2.5 py-1.5 text-xs font-semibold text-sky-900 dark:border-sky-800 dark:bg-sky-950/60 dark:text-sky-200"
                    title="Read-only access: explore the latest audit results. Seeding, crawling, syncing, and attestation are disabled."
                  >
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                    View Only
                  </span>
                  <button
                    type="button"
                    onClick={handleExitViewOnlyToSignIn}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] px-2.5 py-1.5 text-xs font-semibold text-[var(--color-heading)] transition-colors hover:bg-[var(--color-muted)]"
                  >
                    <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                    Sign In
                  </button>
                </>
              )}
              <button
                type="button"
                disabled={viewOnly || Boolean(busyAction)}
                title={
                  viewOnly
                    ? "Disabled in View-Only mode — sign in with a Bearer JWT token to run actions"
                    : "Seed the sandbox AWS AI estate"
                }
                onClick={() => void handleAction("seed")}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] px-3 py-1.5 text-xs font-semibold transition-colors hover:bg-[var(--color-muted)] disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Database className="h-3.5 w-3.5" aria-hidden="true" />
                {busyAction === "seed" ? "Seeding AWS..." : "Seed AWS Estate"}
              </button>

              <button
                type="button"
                disabled={viewOnly || Boolean(busyAction) || (health !== null && !dbConnected)}
                title={
                  viewOnly
                    ? "Disabled in View-Only mode — sign in with a Bearer JWT token to run actions"
                    : health !== null && !dbConnected
                      ? "Connect PostgreSQL 19 via DATABASE_URL first"
                      : "Fast incremental AWS crawl using SHA-256 evidence_hash cache (skips unchanged workloads)"
                }
                onClick={() => void handleAction("crawl")}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-[var(--color-primary)] px-3 py-1.5 text-xs font-semibold text-white transition-opacity hover:opacity-95 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${busyAction === "crawl" ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                {busyAction === "crawl" ? jobProgress || "Crawling AWS..." : "Run AWS Crawl"}
              </button>

              <button
                type="button"
                disabled={viewOnly || Boolean(busyAction) || (health !== null && !dbConnected)}
                title={
                  viewOnly
                    ? "Disabled in View-Only mode — sign in with a Bearer JWT token to run actions"
                    : "Bypass SHA-256 evidence cache and force full micro-batched Gemini reclassification"
                }
                onClick={() => void handleAction("force_crawl")}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] px-2.5 py-1.5 text-xs font-semibold text-[var(--color-heading)] transition-colors hover:bg-[var(--color-muted)] disabled:cursor-not-allowed disabled:opacity-50"
              >
                <RotateCw
                  className={`h-3.5 w-3.5 ${busyAction === "force_crawl" ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                {busyAction === "force_crawl" ? jobProgress || "Re-auditing..." : "Force Re-audit"}
              </button>

              <button
                type="button"
                disabled={viewOnly || Boolean(busyAction) || (health !== null && !dbConnected)}
                title={
                  viewOnly
                    ? "Disabled in View-Only mode — sign in with a Bearer JWT token to run actions"
                    : health !== null && !dbConnected
                      ? "Connect PostgreSQL 19 via DATABASE_URL first"
                      : "Ingest OpenTelemetry GenAI traces and flag behavioral anomalies"
                }
                onClick={() => void handleAction("observe")}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-[var(--color-accent)] px-3 py-1.5 text-xs font-semibold text-white transition-opacity hover:opacity-95 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                {busyAction === "observe" ? jobProgress || "Syncing OTel..." : "Sync OTel Traces"}
              </button>

              {(busyAction === "crawl" ||
                busyAction === "force_crawl" ||
                busyAction === "observe") && (
                  <button
                    type="button"
                    onClick={handleCancelAction}
                    className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-red-300 bg-red-50 px-2.5 py-1.5 text-xs font-semibold text-red-900 transition-colors hover:bg-red-100 dark:border-red-800 dark:bg-red-950/50 dark:text-red-200"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                    Cancel
                  </button>
                )}
            </div>
          </header>

          {authError && (
            <section
              role="alert"
              aria-label={authError.status === 401 ? "Sign-In Required" : "Access Denied"}
              className="mb-4 rounded-xl border border-amber-300 bg-amber-50 p-4 text-xs text-amber-950 shadow-xs dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-100"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-2.5">
                  <KeyRound className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                  <div>
                    <h3 className="text-sm font-bold">
                      {authError.status === 401 ? "Sign-In Required" : "Access Denied"}
                    </h3>
                    <p className="mt-0.5 opacity-90">{authError.message}</p>
                  </div>
                </div>
              </div>
              <form
                className="mt-3 flex flex-wrap items-end gap-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  setViewOnlyMode(false);
                  setViewOnly(false);
                  setStoredAuthToken(tokenInput);
                  setAuthError(null);
                  setBanner(null);
                  void loadAll();
                }}
              >
                <label className="flex min-w-[240px] flex-1 flex-col gap-1">
                  <span className="text-[11px] font-semibold">Bearer JWT</span>
                  <input
                    type="password"
                    value={tokenInput}
                    onChange={(e) => setTokenInput(e.target.value)}
                    placeholder="Paste your Bearer JWT (stored in sessionStorage only)"
                    autoComplete="off"
                    className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] px-2.5 py-1.5 font-mono-code text-xs text-[var(--color-foreground)]"
                  />
                </label>
                <button
                  type="submit"
                  className="cursor-pointer rounded-lg bg-[var(--color-primary)] px-3 py-1.5 text-xs font-semibold text-white transition-opacity hover:opacity-95"
                >
                  Save Token &amp; Retry
                </button>
                {tokenInput && (
                  <button
                    type="button"
                    onClick={() => {
                      setTokenInput("");
                      setStoredAuthToken(null);
                    }}
                    className="cursor-pointer rounded-lg border border-current px-2.5 py-1.5 text-xs font-semibold hover:opacity-80"
                  >
                    Clear Token
                  </button>
                )}
              </form>
              {authError.status === 401 && health?.public_view_enabled && (
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-amber-300/70 pt-3 dark:border-amber-800/70">
                  <p className="text-[11px] opacity-90">
                    Or explore the latest audit results without signing in. Seeding, crawling, OTel
                    sync, and attestation are disabled in View-Only mode.
                  </p>
                  <button
                    type="button"
                    onClick={handleEnterViewOnly}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-amber-400 bg-[var(--color-card)] px-3 py-1.5 text-xs font-semibold text-[var(--color-heading)] transition-colors hover:bg-[var(--color-muted)] dark:border-amber-700"
                  >
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                    View Only
                  </button>
                </div>
              )}
            </section>
          )}

          {health && !health.database_connected && (
            <div
              role="alert"
              className="mb-4 rounded-xl border border-amber-300 bg-amber-50 p-4 text-xs text-amber-950 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200"
            >
              <strong>PostgreSQL 19 is not connected yet.</strong> Add{" "}
              <code className="font-mono-code">
                DATABASE_URL=postgresql+psycopg://postgres:YOUR_PASSWORD@localhost:5432/truvanai
              </code>{" "}
              to <code className="font-mono-code">.env</code>, restart the FastAPI backend, then
              click <strong>Run AWS Crawl</strong> and <strong>Sync OTel Traces</strong>.
            </div>
          )}

          {banner && (
            <div
              role={banner.kind === "error" ? "alert" : "status"}
              aria-live="polite"
              className={`mb-4 flex items-center justify-between gap-3 rounded-xl border px-4 py-2.5 text-xs font-medium shadow-xs ${banner.kind === "error"
                ? "border-red-300 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950/50 dark:text-red-200"
                : banner.kind === "success"
                  ? "border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200"
                  : "border-[var(--color-border)] bg-[var(--color-card)]"
                }`}
            >
              <div className="flex items-center gap-2">
                {banner.kind === "error" ? (
                  <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
                ) : (
                  <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                )}
                <span>{banner.message}</span>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                {banner.kind === "error" && (
                  <button
                    type="button"
                    onClick={() => {
                      setBanner(null);
                      void loadAll();
                    }}
                    className="cursor-pointer rounded-md border border-current px-2 py-0.5 text-[11px] font-semibold hover:opacity-80"
                  >
                    Retry
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setBanner(null)}
                  aria-label="Dismiss notification"
                  className="cursor-pointer rounded p-0.5 hover:opacity-75"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          )}

          <Suspense
            fallback={
              <div aria-busy="true">
                <DashboardSkeleton />
              </div>
            }
          >
            {tab === "overview" && (
              <OverviewPage
                data={overview}
                systems={registry}
                events={events}
                detectionQuality={detectionQuality}
                awsRegion={awsRegion}
                loading={loading}
                databaseConnected={dbConnected}
                busyAction={busyAction}
                readOnly={viewOnly}
                onSelectTraceAgent={handleSelectTraceAgent}
                onNavigateTab={navigateTab}
                onNavigateRegistryWithFilter={handleNavigateRegistryWithFilter}
                onInspectSystem={(s) => setInspectedSystemId(s.system_id)}
                onRunAction={(kind) => void handleAction(kind)}
                onTriggerTestEvent={(preset) => void handleTriggerTestEvent(preset)}
              />
            )}
            {tab === "registry" && (
              <RegistryPage
                systems={registry}
                loading={loading}
                databaseConnected={dbConnected}
                busyAction={busyAction}
                readOnly={viewOnly}
                filterPreset={registryFilterPreset}
                onInspectSystem={(s) => setInspectedSystemId(s.system_id)}
                onRunCrawl={() => void handleAction("crawl")}
              />
            )}
            {tab === "observability" && (
              <ObservabilityPage
                traces={traces}
                metrics={metrics}
                events={events}
                awsRegion={awsRegion}
                loading={loading}
                databaseConnected={dbConnected}
                busyAction={busyAction}
                readOnly={viewOnly}
                initialAgentFilter={traceAgentFilter}
                onRunObserve={() => void handleAction("observe")}
                onTriggerTestEvent={(preset) => void handleTriggerTestEvent(preset)}
              />
            )}
            {tab === "recommendations" && (
              <RecommendationsPage
                data={recs}
                systems={registry}
                loading={loading}
                databaseConnected={dbConnected}
                busyAction={busyAction}
                readOnly={viewOnly}
                onInspectSystem={(s) => setInspectedSystemId(s.system_id)}
                onRunCrawl={() => void handleAction("crawl")}
              />
            )}
          </Suspense>
        </main>
      </div>

      {/* Global ISO/IEC 42001 Registry Detail Drawer */}
      <RegistryDrawer
        system={inspectedSystem}
        readOnly={viewOnly}
        onClose={() => setInspectedSystemId(null)}
        onViewTraces={handleSelectTraceAgent}
        onAttestSystem={handleAttestSystem}
      />
    </div>
  );
}

export default App;
