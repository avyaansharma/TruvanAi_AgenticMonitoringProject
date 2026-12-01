import { Target } from "lucide-react";
import type { DetectionAccuracy, DetectionPRF, DetectionQualityResponse } from "../types";

interface DetectionQualityPanelProps {
  report: DetectionQualityResponse | null;
}

function pct(value: number | null | undefined): string {
  return typeof value === "number" ? `${(value * 100).toFixed(1)}%` : "n/a";
}

function accuracyLabel(acc: DetectionAccuracy | undefined): string {
  if (!acc || acc.total === 0) return "n/a";
  return `${pct(acc.accuracy)} (${acc.correct}/${acc.total})`;
}

function Metric({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-lg border border-[var(--color-border)] p-3">
      <div className="text-[11px] font-semibold uppercase tracking-wide text-[var(--color-muted-foreground)]">
        {label}
      </div>
      <div className="mt-1 text-xl font-bold tabular-nums text-[var(--color-heading)]">{value}</div>
      {hint ? (
        <div className="mt-0.5 text-[11px] text-[var(--color-muted-foreground)]">{hint}</div>
      ) : null}
    </div>
  );
}

function tierLabel(key: string): string {
  const m = /^tier_(\d+)$/.exec(key);
  return m ? `Tier ${m[1]}` : key;
}

export function DetectionQualityPanel({ report }: DetectionQualityPanelProps) {
  if (!report) return null;

  const header = (
    <div className="flex items-center gap-2">
      <Target className="h-4 w-4 text-[var(--color-primary)]" aria-hidden="true" />
      <h3 className="text-sm font-bold text-[var(--color-heading)]">Detection Quality</h3>
    </div>
  );

  if (!report.available || !report.overall) {
    return (
      <section
        className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs"
        aria-label="Detection quality"
      >
        {header}
        <p className="mt-1 text-xs text-[var(--color-muted-foreground)]">
          {report.reason ?? "No detection-quality report is available for this deployment."}
        </p>
      </section>
    );
  }

  const o: DetectionPRF = report.overall;
  const tiers = Object.entries(report.per_tier ?? {});
  const fps = report.false_positives ?? [];
  const fns = report.false_negatives ?? [];

  return (
    <section
      className="rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 shadow-xs"
      aria-label="Detection quality"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        {header}
        <span className="font-mono-code text-[11px] text-[var(--color-muted-foreground)]">
          {report.phase ? `${report.phase} • ` : ""}
          {(() => {
            if (!report.generated_at) return "time unknown";
            const d = new Date(report.generated_at);
            return Number.isNaN(d.getTime()) ? "time unknown" : d.toLocaleString();
          })()}
        </span>
      </div>
      <p className="mt-0.5 text-xs text-[var(--color-muted-foreground)]">
        Measured against local ground truth ({report.expected_positives ?? 0} positives,{" "}
        {report.expected_negatives ?? 0} negatives, {report.expected_ambiguous ?? 0} ambiguous excluded)
      </p>

      <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-5">
        <Metric label="Precision" value={pct(o.precision)} hint={`${o.tp} TP / ${o.fp} FP`} />
        <Metric label="Recall" value={pct(o.recall)} hint={`${o.tp} TP / ${o.fn} FN`} />
        <Metric label="F1 score" value={pct(o.f1)} />
        <Metric label="Agentic accuracy" value={accuracyLabel(report.agentic_accuracy)} />
        <Metric label="Risk-tier accuracy" value={accuracyLabel(report.risk_tier_accuracy)} />
      </div>

      {tiers.length > 0 ? (
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs" aria-label="Detection quality by difficulty tier">
            <thead className="text-[var(--color-muted-foreground)]">
              <tr>
                <th className="py-1 pr-3 font-semibold">Difficulty</th>
                <th className="py-1 pr-3 font-semibold">Precision</th>
                <th className="py-1 pr-3 font-semibold">Recall</th>
                <th className="py-1 pr-3 font-semibold">F1</th>
                <th className="py-1 font-semibold">TP / FP / FN</th>
              </tr>
            </thead>
            <tbody className="font-mono-code tabular-nums">
              {tiers.map(([key, t]) => (
                <tr key={key} className="border-t border-[var(--color-border)]">
                  <td className="py-1 pr-3 font-semibold">{tierLabel(key)}</td>
                  <td className="py-1 pr-3">{pct(t.precision)}</td>
                  <td className="py-1 pr-3">{pct(t.recall)}</td>
                  <td className="py-1 pr-3">{pct(t.f1)}</td>
                  <td className="py-1">
                    {t.tp} / {t.fp} / {t.fn}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      {fps.length + fns.length > 0 ? (
        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
          <MissList title={`False positives (${fps.length})`} items={fps} />
          <MissList title={`False negatives (${fns.length})`} items={fns} />
        </div>
      ) : null}
    </section>
  );
}

function MissList({
  title,
  items,
}: {
  title: string;
  items: { name: string; resource_type: string }[];
}) {
  return (
    <div>
      <h4 className="text-xs font-bold text-[var(--color-heading)]">{title}</h4>
      {items.length === 0 ? (
        <p className="mt-1 text-xs text-[var(--color-muted-foreground)]">None</p>
      ) : (
        <ul className="mt-1 space-y-0.5 text-xs">
          {items.map((it) => (
            <li key={`${it.resource_type}:${it.name}`} className="font-mono-code">
              {it.name}{" "}
              <span className="text-[var(--color-muted-foreground)]">({it.resource_type})</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
