import {
  AlertOctagon,
  Brain,
  Clock,
  Cpu,
  Gauge,
  Radio,
  Repeat,
  ShieldAlert,
  Sparkles,
  Terminal,
  Zap,
} from "lucide-react";
import { useMemo } from "react";
import type { TelemetrySpan, TraceGroup } from "../types";
import { AnomalyBadge } from "./Badges";

interface TraceWaterfallProps {
  trace: TraceGroup | null;
}

interface OrderedSpan {
  span: TelemetrySpan;
  depth: number;
  offsetPct: number;
  widthPct: number;
}

function buildOrderedSpans(spans: TelemetrySpan[]): OrderedSpan[] {
  if (spans.length === 0) return [];

  const byId = new Map<string, TelemetrySpan>();
  const children = new Map<string, TelemetrySpan[]>();
  const roots: TelemetrySpan[] = [];

  for (const sp of spans) {
    byId.set(sp.span_id, sp);
  }

  for (const sp of spans) {
    if (sp.parent_span_id && byId.has(sp.parent_span_id)) {
      const list = children.get(sp.parent_span_id) || [];
      list.push(sp);
      children.set(sp.parent_span_id, list);
    } else {
      roots.push(sp);
    }
  }

  const sortSpans = (a: TelemetrySpan, b: TelemetrySpan) => {
    const tDiff =
      new Date(a.timestamp_start).getTime() - new Date(b.timestamp_start).getTime();
    if (!Number.isNaN(tDiff) && tDiff !== 0) return tDiff;
    return (a.step_index || 0) - (b.step_index || 0);
  };

  roots.sort(sortSpans);
  for (const list of children.values()) {
    list.sort(sortSpans);
  }

  const flattened: { span: TelemetrySpan; depth: number }[] = [];
  const visited = new Set<string>();

  function visit(sp: TelemetrySpan, depth: number) {
    if (visited.has(sp.span_id)) return;
    visited.add(sp.span_id);
    flattened.push({ span: sp, depth });
    const kids = children.get(sp.span_id) || [];
    for (const child of kids) {
      visit(child, Math.min(depth + 1, 4));
    }
  }

  for (const r of roots) {
    visit(r, 0);
  }
  for (const sp of spans) {
    if (!visited.has(sp.span_id)) {
      visit(sp, 0);
    }
  }

  const startTimes = flattened.map((item) => new Date(item.span.timestamp_start).getTime());
  const validStarts = startTimes.filter((t) => !Number.isNaN(t));
  const minStart = validStarts.length > 0 ? Math.min(...validStarts) : 0;

  let maxEnd = minStart;
  for (const item of flattened) {
    const st = new Date(item.span.timestamp_start).getTime();
    const en = new Date(item.span.timestamp_end).getTime();
    const dur = Math.max(0, item.span.duration_ms || 0);
    const candidateEnd = !Number.isNaN(en) ? en : !Number.isNaN(st) ? st + dur : minStart + dur;
    if (candidateEnd > maxEnd) maxEnd = candidateEnd;
  }

  const totalWindowMs = Math.max(
    1,
    maxEnd - minStart,
    ...flattened.map((item) => item.span.duration_ms || 1)
  );

  const hasTimeSpread =
    validStarts.length > 1 && Math.max(...validStarts) - Math.min(...validStarts) > 1;

  return flattened.map(({ span, depth }, idx) => {
    const dur = Math.max(1, span.duration_ms || 1);
    let offsetPct = 0;
    if (hasTimeSpread) {
      const st = new Date(span.timestamp_start).getTime();
      if (!Number.isNaN(st)) {
        offsetPct = Math.max(0, Math.min(92, ((st - minStart) / totalWindowMs) * 100));
      }
    } else if (depth > 0 && flattened.length > 1) {
      offsetPct = Math.min(40, idx * 4);
    }

    const rawWidth = (dur / totalWindowMs) * 100;
    const widthPct = Math.max(4, Math.min(100 - offsetPct, rawWidth));
    return { span, depth, offsetPct, widthPct };
  });
}

export function TraceWaterfall({ trace }: TraceWaterfallProps) {
  const orderedSpans = useMemo(
    () => (trace ? buildOrderedSpans(trace.spans) : []),
    [trace]
  );

  if (!trace) {
    return (
      <div className="flex h-64 items-center justify-center rounded-xl border border-dashed border-[var(--color-border)] bg-[var(--color-card)] p-6 text-center text-sm text-[var(--color-muted-foreground)]">
        Select an OpenTelemetry trace on the left to inspect its parent-child span waterfall, tool
        retries, guardrails, latency (TTFT/tok/s), and Gemini anomaly analysis.
      </div>
    );
  }

  const loopCount = trace.spans.filter((s) => s.loop_detected).length;
  const guardrailCount = trace.spans.filter((s) => s.guardrail_triggered).length;
  const conversationId = trace.spans.find((s) => s.conversation_id)?.conversation_id;
  const serviceName = trace.spans.find((s) => s.service_name)?.service_name;

  const ttftValues = trace.spans
    .filter((s) => typeof s.ttft_ms === "number" && s.ttft_ms > 0 && !s.ttft_estimated)
    .map((s) => s.ttft_ms as number);
  const avgTtftMs =
    ttftValues.length > 0
      ? ttftValues.reduce((a, b) => a + b, 0) / ttftValues.length
      : null;

  const tpsValues = trace.spans
    .map((s) => s.tokens_per_second)
    .filter((v): v is number => typeof v === "number" && v > 0);
  const avgTps =
    tpsValues.length > 0
      ? tpsValues.reduce((a, b) => a + b, 0) / tpsValues.length
      : null;

  const totalReasoningSteps = trace.spans.reduce(
    (sum, s) => sum + (s.reasoning_steps_count || 0),
    0
  );

  const uniqueAnomalySummaries = Array.from(
    new Set(
      trace.spans
        .map((s) => s.anomaly_summary?.trim())
        .filter((v): v is string => Boolean(v))
    )
  );

  const violatedPolicies = Array.from(
    new Set(
      trace.spans
        .map((s) => s.policy_violated?.trim())
        .filter((v): v is string => Boolean(v))
    )
  );

  return (
    <div className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--color-border)] pb-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-base font-bold text-[var(--color-heading)]">{trace.agent_name}</h3>
            {trace.has_anomaly ? (
              trace.anomaly_flags.map((f) => <AnomalyBadge key={f} flag={f} />)
            ) : (
              <AnomalyBadge flag="none" />
            )}
          </div>
          <p className="mt-1 font-mono-code text-xs break-all text-[var(--color-muted-foreground)]">
            trace_id: {trace.trace_id}
            {serviceName ? ` • svc: ${serviceName}` : ""}
            {conversationId ? ` • conv: ${conversationId}` : ""}
          </p>
        </div>

        <div className="flex flex-wrap gap-2 font-mono-code text-xs tabular-nums">
          <div className="rounded-md bg-[var(--color-muted)]/60 px-2 py-1">
            <span className="text-[var(--color-muted-foreground)]">Duration: </span>
            <strong>{trace.total_duration_ms.toFixed(0)} ms</strong>
          </div>
          {avgTtftMs !== null && (
            <div className="rounded-md bg-[var(--color-muted)]/60 px-2 py-1">
              <span className="text-[var(--color-muted-foreground)]">Avg TTFT: </span>
              <strong>{avgTtftMs.toFixed(0)} ms</strong>
            </div>
          )}
          {avgTps !== null && (
            <div className="rounded-md bg-[var(--color-muted)]/60 px-2 py-1">
              <span className="text-[var(--color-muted-foreground)]">Speed: </span>
              <strong>{avgTps.toFixed(1)} tok/s</strong>
            </div>
          )}
          {totalReasoningSteps > 0 && (
            <div className="rounded-md bg-[var(--color-muted)]/60 px-2 py-1">
              <span className="text-[var(--color-muted-foreground)]">Steps: </span>
              <strong>{totalReasoningSteps}</strong>
            </div>
          )}
          <div className="rounded-md bg-[var(--color-muted)]/60 px-2 py-1">
            <span className="text-[var(--color-muted-foreground)]">Tokens: </span>
            <strong>
              {trace.total_input_tokens.toLocaleString()} in /{" "}
              {trace.total_output_tokens.toLocaleString()} out
            </strong>
          </div>
          <div className="rounded-md bg-[var(--color-muted)]/60 px-2 py-1">
            <span className="text-[var(--color-muted-foreground)]">Cost: </span>
            <strong>${trace.total_cost_usd.toFixed(5)}</strong>
          </div>
        </div>
      </div>

      {/* Gemini Executive Anomaly Root-Cause & Remediation Card */}
      {uniqueAnomalySummaries.length > 0 && (
        <div className="mt-3 rounded-lg border border-amber-300 bg-amber-50/80 p-3 text-xs dark:border-amber-700/80 dark:bg-amber-950/40">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-bold uppercase tracking-wide text-amber-950 dark:text-amber-200">
              <Sparkles className="h-3.5 w-3.5 text-[var(--color-accent)]" aria-hidden="true" />
              Gemini Executive Anomaly Analysis
            </div>
            {violatedPolicies.length > 0 && (
              <div className="flex flex-wrap gap-1">
                {violatedPolicies.map((pol) => (
                  <span
                    key={pol}
                    className="rounded border border-red-300 bg-red-100 px-1.5 py-0.5 font-mono-code text-[10px] font-bold text-red-900 dark:border-red-700 dark:bg-red-950/70 dark:text-red-200"
                  >
                    Policy: {pol}
                  </span>
                ))}
              </div>
            )}
          </div>
          <ul className="mt-1.5 space-y-1 text-slate-800 dark:text-slate-200">
            {uniqueAnomalySummaries.map((summary, i) => (
              <li key={i} className="leading-relaxed">
                {summary}
              </li>
            ))}
          </ul>
        </div>
      )}

      {(loopCount > 0 || guardrailCount > 0) && (
        <div className="mt-3 flex flex-wrap gap-2 text-xs">
          {loopCount > 0 && (
            <span className="inline-flex items-center gap-1.5 rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 font-semibold text-amber-900 dark:border-amber-700 dark:bg-amber-950/60 dark:text-amber-200">
              <Repeat className="h-3.5 w-3.5" aria-hidden="true" />
              {loopCount} span{loopCount > 1 ? "s" : ""} flagged for tool retry loop
            </span>
          )}
          {guardrailCount > 0 && (
            <span className="inline-flex items-center gap-1.5 rounded-md border border-red-300 bg-red-50 px-2.5 py-1 font-semibold text-red-900 dark:border-red-700 dark:bg-red-950/60 dark:text-red-200">
              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              {guardrailCount} guardrail intervention{guardrailCount > 1 ? "s" : ""}
            </span>
          )}
        </div>
      )}

      <div className="mt-4 space-y-2.5">
        {orderedSpans.map(({ span, depth, offsetPct, widthPct }) => {
          const isErr = span.status_code === "ERROR" || span.behavior_anomaly_flag !== "none";
          const Icon =
            span.operation_name === "execute_tool"
              ? Terminal
              : span.operation_name === "chat"
                ? Cpu
                : Clock;

          const barColorClass = isErr
            ? "bg-[var(--color-destructive)]"
            : span.operation_name === "execute_tool"
              ? "bg-[var(--color-accent)]"
              : span.operation_name === "chat"
                ? "bg-[var(--color-secondary)]"
                : "bg-[var(--color-primary)]";

          return (
            <div
              key={span.span_id}
              style={{ marginLeft: depth > 0 ? `${depth * 18}px` : undefined }}
              className={`rounded-lg border p-3 transition-colors ${
                isErr
                  ? "border-red-300 bg-red-50/50 dark:border-red-800 dark:bg-red-950/35"
                  : "border-[var(--color-border)] bg-[var(--color-background)]/65"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      isErr ? "text-[var(--color-destructive)]" : "text-[var(--color-primary)]"
                    }`}
                    aria-hidden="true"
                  />
                  <span className="font-mono-code text-xs font-bold">
                    {span.operation_name}
                    {span.tool_name ? ` ${span.tool_name}` : ""}
                    {!span.tool_name && span.request_model ? ` (${span.request_model})` : ""}
                  </span>
                  <span className="rounded bg-[var(--color-muted)] px-1.5 py-0.5 font-mono-code text-[10px]">
                    {span.span_kind}
                  </span>
                  {span.step_index > 0 && (
                    <span className="rounded bg-[var(--color-muted)] px-1.5 py-0.5 font-mono-code text-[10px] tabular-nums text-[var(--color-muted-foreground)]">
                      step #{span.step_index}
                    </span>
                  )}
                  {span.retry_count > 0 && (
                    <span className="rounded bg-amber-100 px-1.5 py-0.5 font-mono-code text-[10px] font-semibold tabular-nums text-amber-900 dark:bg-amber-900/70 dark:text-amber-200">
                      retry #{span.retry_count}
                    </span>
                  )}
                  {span.loop_detected && (
                    <span className="inline-flex items-center gap-1 rounded bg-red-100 px-1.5 py-0.5 font-mono-code text-[10px] font-bold uppercase text-red-900 dark:bg-red-900/70 dark:text-red-200">
                      <Repeat className="h-2.5 w-2.5" aria-hidden="true" />
                      Loop Detected
                    </span>
                  )}
                  {span.policy_violated && (
                    <span className="inline-flex items-center gap-1 rounded border border-rose-300 bg-rose-100 px-1.5 py-0.5 font-mono-code text-[10px] font-bold text-rose-900 dark:border-rose-700 dark:bg-rose-950/70 dark:text-rose-200">
                      policy: {span.policy_violated}
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-2.5 font-mono-code text-xs tabular-nums">
                  {span.behavior_anomaly_flag !== "none" && (
                    <AnomalyBadge flag={span.behavior_anomaly_flag} />
                  )}
                  <span className="font-semibold">{span.duration_ms.toFixed(0)} ms</span>
                </div>
              </div>

              {/* Relative Time-Offset Waterfall Bar */}
              <div
                className="relative mt-2 h-2.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800"
                aria-label={`Span duration ${span.duration_ms.toFixed(0)} milliseconds`}
              >
                <div
                  className={`absolute top-0 bottom-0 rounded-full ${barColorClass}`}
                  style={{
                    left: `${offsetPct}%`,
                    width: `${widthPct}%`,
                  }}
                />
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-x-3.5 gap-y-1 font-mono-code text-[11px] tabular-nums text-[var(--color-muted-foreground)]">
                {span.provider_name && <span>provider={span.provider_name}</span>}
                {(span.input_tokens > 0 || span.output_tokens > 0) && (
                  <span>
                    tokens={span.input_tokens.toLocaleString()}in/
                    {span.output_tokens.toLocaleString()}out (${span.estimated_cost_usd.toFixed(5)})
                  </span>
                )}
                {typeof span.ttft_ms === "number" && span.ttft_ms > 0 && (
                  <span className="inline-flex items-center gap-1 text-[var(--color-foreground)]">
                    <Zap className="h-3 w-3 text-[var(--color-accent)]" aria-hidden="true" />
                    TTFT={span.ttft_ms.toFixed(0)}ms
                    {span.ttft_estimated && (
                      <span
                        title="Estimated TTFT (fallback heuristic — excluded from measured avg)"
                        className="rounded bg-amber-100 px-1 py-0.5 text-[9px] font-semibold uppercase text-amber-800 dark:bg-amber-900/60 dark:text-amber-200"
                      >
                        est.
                      </span>
                    )}
                  </span>
                )}
                {typeof span.tokens_per_second === "number" && span.tokens_per_second > 0 && (
                  <span className="inline-flex items-center gap-1 text-[var(--color-foreground)]">
                    <Gauge className="h-3 w-3 text-[var(--color-primary)]" aria-hidden="true" />
                    {span.tokens_per_second.toFixed(1)} tok/s
                  </span>
                )}
                {typeof span.reasoning_steps_count === "number" &&
                  span.reasoning_steps_count > 0 && (
                    <span className="inline-flex items-center gap-1">
                      <Brain className="h-3 w-3" aria-hidden="true" />
                      {span.reasoning_steps_count} steps
                    </span>
                  )}
                {span.finish_reasons.length > 0 && (
                  <span>finish={span.finish_reasons.join(",")}</span>
                )}
                {span.tool_type && <span>tool_type={span.tool_type}</span>}
                {span.cloudwatch_log_stream && (
                  <span className="inline-flex items-center gap-1">
                    <Radio className="h-3 w-3" aria-hidden="true" />
                    cw={span.cloudwatch_log_stream}
                  </span>
                )}
                {span.status_code === "ERROR" && (
                  <span className="font-semibold text-red-700 dark:text-red-300">
                    status=ERROR
                  </span>
                )}
                {span.error_type && (
                  <span className="inline-flex items-center gap-1 font-semibold text-red-700 dark:text-red-300">
                    <AlertOctagon className="h-3 w-3" aria-hidden="true" />
                    {span.error_type}
                  </span>
                )}
              </div>

              {span.guardrail_triggered && (
                <div className="mt-2 flex items-start gap-2 rounded border border-red-300 bg-red-100/75 px-2.5 py-1.5 text-xs text-red-950 dark:border-red-800 dark:bg-red-950/65 dark:text-red-200">
                  <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{span.guardrail_reason || "Guardrail triggered"}</span>
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Waterfall Color Legend */}
      <div className="mt-4 flex flex-wrap items-center gap-4 border-t border-[var(--color-border)] pt-3 text-[11px] text-[var(--color-muted-foreground)]">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-full bg-[var(--color-primary)]" aria-hidden="true" />
          Agent Invocation
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-full bg-[var(--color-secondary)]" aria-hidden="true" />
          LLM Inference (chat)
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-full bg-[var(--color-accent)]" aria-hidden="true" />
          Tool Execution
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-full bg-[var(--color-destructive)]" aria-hidden="true" />
          Anomaly / Error
        </span>
      </div>
    </div>
  );
}
