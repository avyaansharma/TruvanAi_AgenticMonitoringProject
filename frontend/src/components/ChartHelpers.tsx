import type { TooltipProps } from "recharts";

interface ChartTooltipProps extends TooltipProps<number, string> {
  valueSuffix?: string;
  labelFormatter?: (label: string) => string;
}

export function ChartTooltip({
  active,
  payload,
  label,
  valueSuffix = "",
  labelFormatter,
}: ChartTooltipProps) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }

  const displayLabel =
    label !== undefined && label !== null
      ? labelFormatter
        ? labelFormatter(String(label))
        : String(label)
      : "";

  return (
    <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] px-3 py-2 text-xs text-[var(--color-foreground)] shadow-lg">
      {displayLabel && (
        <div className="mb-1.5 border-b border-[var(--color-border)] pb-1 font-mono-code font-semibold text-[var(--color-heading)]">
          {displayLabel}
        </div>
      )}
      <div className="space-y-1">
        {payload.map((entry, idx) => (
          <div key={`${String(entry.dataKey)}-${idx}`} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-[var(--color-muted-foreground)]">
              <span
                className="inline-block h-2.5 w-2.5 shrink-0 rounded-xs"
                style={{ backgroundColor: entry.color || "var(--color-primary)" }}
                aria-hidden="true"
              />
              <span>{entry.name || entry.dataKey}</span>
            </span>
            <span className="font-mono-code font-bold tabular-nums text-[var(--color-foreground)]">
              {typeof entry.value === "number" ? entry.value.toLocaleString() : entry.value}
              {valueSuffix}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export const CHART_AXIS_TICK = {
  fill: "var(--chart-tick)",
  fontSize: 11,
};

export const CHART_AXIS_TICK_SM = {
  fill: "var(--chart-tick)",
  fontSize: 10,
};

export const CHART_CURSOR = {
  fill: "var(--chart-cursor)",
};

export function ChartEmptyState({ message }: { message: string }) {
  return (
    <div className="flex h-full min-h-40 items-center justify-center rounded-lg border border-dashed border-[var(--color-border)] bg-[var(--color-background)]/50 px-4 text-center text-xs text-[var(--color-muted-foreground)]">
      {message}
    </div>
  );
}

export function DashboardSkeleton() {
  return (
    <div className="space-y-5 animate-pulse" role="status" aria-label="Loading dashboard data">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {Array.from({ length: 5 }).map((_, i) => (
          <div
            key={i}
            className="h-24 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4"
          >
            <div className="h-3 w-24 rounded bg-[var(--color-muted)]" />
            <div className="mt-3 h-7 w-16 rounded bg-[var(--color-muted)]" />
            <div className="mt-2 h-2.5 w-32 rounded bg-[var(--color-muted)]" />
          </div>
        ))}
      </div>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="h-72 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4 lg:col-span-2">
          <div className="h-4 w-56 rounded bg-[var(--color-muted)]" />
          <div className="mt-4 h-52 rounded-lg bg-[var(--color-muted)]/60" />
        </div>
        <div className="h-72 rounded-xl border border-[var(--color-border)] bg-[var(--color-card)] p-4">
          <div className="h-4 w-40 rounded bg-[var(--color-muted)]" />
          <div className="mt-4 h-52 rounded-lg bg-[var(--color-muted)]/60" />
        </div>
      </div>
      <span className="sr-only">Loading TruvanAI executive telemetry and ISO 42001 registry...</span>
    </div>
  );
}
