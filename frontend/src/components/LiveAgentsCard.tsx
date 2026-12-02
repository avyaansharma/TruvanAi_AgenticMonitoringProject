import { Activity, ArrowUpRight, Bot, ShieldAlert, ShieldCheck, Wrench } from "lucide-react";
import { CompliancePill } from "./Badges";
import type { RegistrySystem } from "../types";

interface LiveAgentsCardProps {
  systems: RegistrySystem[];
  onInspectSystem: (system: RegistrySystem) => void;
}

function sourceBadgeLabel(source: string): { label: string; className: string } {
  const s = (source || "").toLowerCase();
  if (s === "behavioral_deterministic") {
    return {
      label: "Behavioral Deterministic",
      className:
        "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
    };
  }
  if (s === "gemini") {
    return {
      label: "Gemini",
      className: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
    };
  }
  return {
    label: "Heuristic",
    className: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  };
}

export function LiveAgentsCard({ systems, onInspectSystem }: LiveAgentsCardProps) {
  const liveAgents = systems.filter((s) => {
    if (!s.is_agent) return false;
    if (s.lifecycle_status === "missing_in_aws") return false;
    if (s.discovery_source === "self_dogfood") return false;
    const hasBehavioral = Boolean(s.agent_indicators?.behavioral_profile);
    return hasBehavioral || s.aws_service === "bedrock-agentcore";
  });

  return (
    <section
      aria-label="Live Agents"
      className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="relative flex h-2.5 w-2.5" aria-hidden="true">
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
            <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-emerald-500" />
          </span>
          <Bot className="h-4 w-4 text-[var(--color-primary)]" aria-hidden="true" />
          <h2 className="text-sm font-bold text-[var(--color-heading)]">Live Agents</h2>
          <span className="rounded-full border border-[var(--color-border)] bg-[var(--color-background)] px-2 py-0.5 font-mono-code text-xs font-semibold tabular-nums text-[var(--color-heading)]">
            {liveAgents.length}
          </span>
        </div>
        <span className="text-xs text-[var(--color-muted-foreground)]">
          Real-time &amp; behavioral agents discovered across AWS
        </span>
      </div>

      {liveAgents.length === 0 ? (
        <div className="mt-3 rounded-lg border border-dashed border-[var(--color-border)] bg-[var(--color-background)] p-4 text-center text-xs text-[var(--color-muted-foreground)]">
          No live autonomous agents detected in the current crawl window.
        </div>
      ) : (
        <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
          {liveAgents.map((agent) => {
            const bp = agent.agent_indicators?.behavioral_profile;
            const srcBadge = sourceBadgeLabel(agent.classification_source);
            const confPct = Math.round((agent.classification_confidence || 0) * 100);
            const writeCount = bp?.observed_write_actions?.length ?? 0;
            const toolLoops = bp?.interleaved_tool_loops ?? 0;
            const guarded = Boolean(bp?.has_runtime_guardrail);

            return (
              <button
                key={agent.system_id}
                type="button"
                onClick={() => onInspectSystem(agent)}
                className="group flex cursor-pointer flex-col justify-between rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] p-3 text-left transition-colors hover:border-[var(--color-primary)] focus-visible:outline-2 focus-visible:outline-[var(--color-primary)]"
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate font-mono-code text-xs font-bold text-[var(--color-heading)]">
                          {agent.name}
                        </span>
                        <ArrowUpRight
                          className="h-3.5 w-3.5 shrink-0 text-[var(--color-muted-foreground)] opacity-0 transition-opacity group-hover:opacity-100"
                          aria-hidden="true"
                        />
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        <span className="rounded bg-[var(--color-muted)] px-1.5 py-0.5 font-mono-code text-[10px] font-semibold text-[var(--color-heading)]">
                          {agent.aws_service}
                        </span>
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${srcBadge.className}`}
                        >
                          {srcBadge.label} ({confPct}%)
                        </span>
                      </div>
                    </div>
                    <CompliancePill score={agent.compliance_score} />
                  </div>

                  {bp ? (
                    <div className="mt-2.5 flex flex-wrap items-center gap-2 text-[11px] text-[var(--color-muted-foreground)]">
                      <span className="inline-flex items-center gap-1">
                        <Activity className="h-3 w-3 text-emerald-500" aria-hidden="true" />
                        loops: <strong className="text-[var(--color-heading)]">{toolLoops}</strong>
                      </span>
                      <span className="inline-flex items-center gap-1">
                        <Wrench className="h-3 w-3 text-sky-500" aria-hidden="true" />
                        writes: <strong className="text-[var(--color-heading)]">{writeCount}</strong>
                      </span>
                      <span className="inline-flex items-center gap-1">
                        {guarded ? (
                          <ShieldCheck className="h-3 w-3 text-emerald-500" aria-hidden="true" />
                        ) : (
                          <ShieldAlert className="h-3 w-3 text-amber-500" aria-hidden="true" />
                        )}
                        {guarded ? "Guarded" : "Unguarded"}
                      </span>
                    </div>
                  ) : (
                    <p className="mt-2 line-clamp-2 text-[11px] text-[var(--color-muted-foreground)]">
                      {agent.description || agent.ai_type}
                    </p>
                  )}
                </div>

                <div className="mt-2 flex items-center justify-between border-t border-[var(--color-border)] pt-2 text-[10px] text-[var(--color-muted-foreground)]">
                  <span>{agent.autonomy_level.replace(/_/g, " ")}</span>
                  <span className="font-mono-code">{agent.aws_region}</span>
                </div>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
}
