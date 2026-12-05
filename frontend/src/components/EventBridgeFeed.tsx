import { Activity, CheckCircle2, Play, Radio, Zap } from "lucide-react";
import { useState } from "react";
import type { GovernanceEvent } from "../types";

export type TestEventPreset = "create_agent" | "put_parameter";

interface EventBridgeFeedProps {
  events: GovernanceEvent[];
  awsRegion: string;
  databaseConnected: boolean;
  busyAction: string;
  readOnly?: boolean;
  onTriggerTestEvent: (preset: TestEventPreset) => void;
  onSelectTraceAgent?: (agentName: string) => void;
  compact?: boolean;
}

function formatEventTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function shortenArn(arn: string): string {
  if (!arn) return "unknown";
  const parts = arn.split(":");
  return parts[parts.length - 1] || arn;
}

export function EventBridgeFeed({
  events,
  awsRegion,
  databaseConnected,
  busyAction,
  readOnly = false,
  onTriggerTestEvent,
  onSelectTraceAgent,
  compact = false,
}: EventBridgeFeedProps) {
  const [preset, setPreset] = useState<TestEventPreset>("create_agent");
  const visibleEvents = compact ? events.slice(0, 6) : events.slice(0, 15);
  const isSending = busyAction === "eventbridge";

  return (
    <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Zap className="h-4 w-4 text-[var(--color-accent)]" aria-hidden="true" />
            <h3 className="text-sm font-bold text-[var(--color-heading)]">
              AWS EventBridge / CloudTrail Real-Time Governance Feed
            </h3>
            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-mono-code text-[10px] font-semibold text-emerald-800 dark:border-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-200">
              <Radio className="h-2.5 w-2.5" aria-hidden="true" />
              {awsRegion}
            </span>
          </div>
          <p className="mt-0.5 text-xs text-[var(--color-muted-foreground)]">
            Event-driven incremental AI registry upserts triggered by AWS CloudTrail API calls
            (CreateAgent, PutParameter, CreateFunction, CreateEndpoint)
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            value={preset}
            disabled={readOnly}
            onChange={(e) => setPreset(e.target.value as TestEventPreset)}
            aria-label="Select simulated EventBridge event type"
            className="cursor-pointer rounded-lg border border-[var(--color-border)] bg-[var(--color-background)] px-2.5 py-1.5 font-medium disabled:cursor-not-allowed disabled:opacity-50"
          >
            <option value="create_agent">Bedrock CreateAgent</option>
            <option value="put_parameter">SSM PutParameter Drift</option>
          </select>
          <button
            type="button"
            disabled={readOnly || !databaseConnected || Boolean(busyAction)}
            onClick={() => onTriggerTestEvent(preset)}
            title={
              readOnly
                ? "Disabled in View-Only mode — sign in with a Bearer JWT token to trigger events"
                : !databaseConnected
                  ? "Connect PostgreSQL 19 first"
                  : "Send a realistic AWS EventBridge CloudTrail envelope to POST /api/events/aws-eventbridge"
            }
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-[var(--color-primary)] px-3 py-1.5 font-semibold text-[var(--color-on-primary)] transition-opacity hover:opacity-95 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            {isSending ? "Processing Event..." : "Test EventBridge Event"}
          </button>
        </div>
      </div>

      {visibleEvents.length === 0 ? (
        <div className="mt-3 rounded-lg border border-dashed border-[var(--color-border)] bg-[var(--color-background)]/50 p-4 text-center text-xs text-[var(--color-muted-foreground)]">
          No EventBridge CloudTrail events recorded yet. Click{" "}
          <strong>Test EventBridge Event</strong> to simulate a real-time AWS{" "}
          <code className="font-mono-code">CreateAgent</code> or{" "}
          <code className="font-mono-code">PutParameter</code> event and watch the ISO 42001
          registry update immediately.
        </div>
      ) : (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[var(--color-border)] text-[var(--color-muted-foreground)]">
                <th className="py-2 pr-3 font-semibold">Event</th>
                <th className="py-2 pr-3 font-semibold">Resource Key</th>
                <th className="py-2 pr-3 font-semibold">Action Taken</th>
                <th className="py-2 pr-3 font-semibold">Actor</th>
                <th className="py-2 pr-3 font-semibold">Status</th>
                <th className="py-2 text-right font-semibold">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-border)]">
              {visibleEvents.map((ev) => (
                <tr key={ev.event_id} className="transition-colors hover:bg-[var(--color-muted)]/45">
                  <td className="py-2 pr-3 font-mono-code">
                    <div className="font-semibold text-[var(--color-heading)]">{ev.event_name}</div>
                    <div className="text-[10px] text-[var(--color-muted-foreground)]">
                      {ev.event_source}
                    </div>
                  </td>
                  <td className="py-2 pr-3 font-mono-code font-medium text-[var(--color-primary)]">
                    {ev.resource_key || "—"}
                  </td>
                  <td className="py-2 pr-3">
                    <span className="rounded bg-[var(--color-muted)] px-1.5 py-0.5 font-mono-code text-[11px]">
                      {ev.action_taken}
                    </span>
                  </td>
                  <td
                    className="py-2 pr-3 font-mono-code text-[11px] text-[var(--color-muted-foreground)]"
                    title={ev.actor_arn}
                  >
                    {shortenArn(ev.actor_arn)}
                  </td>
                  <td className="py-2 pr-3">
                    <div className="flex items-center gap-1.5">
                      <span className="inline-flex items-center gap-1 rounded border border-emerald-300 bg-emerald-50 px-1.5 py-0.5 font-mono-code text-[10px] font-semibold uppercase text-emerald-900 dark:border-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-200">
                        <CheckCircle2 className="h-2.5 w-2.5" aria-hidden="true" />
                        {ev.status || "processed"}
                      </span>
                      {ev.trace_id && onSelectTraceAgent && (
                        <button
                          type="button"
                          onClick={() => onSelectTraceAgent("TruvanAI-EventBridge-Trigger")}
                          title={`Inspect OTel trace ${ev.trace_id}`}
                          className="inline-flex cursor-pointer items-center gap-0.5 text-[10px] font-semibold text-[var(--color-primary)] hover:underline"
                        >
                          <Activity className="h-3 w-3" aria-hidden="true" />
                          Trace
                        </button>
                      )}
                    </div>
                  </td>
                  <td className="py-2 text-right font-mono-code text-[11px] tabular-nums text-[var(--color-muted-foreground)]">
                    {formatEventTime(ev.event_time)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
