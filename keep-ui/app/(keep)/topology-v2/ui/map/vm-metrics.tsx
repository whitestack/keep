import {
  formatVmPercent,
  formatVmRam,
  type VmMetrics,
} from "@/app/(keep)/topology-v2/lib/vm-metrics";
import { formatRelativeTime } from "@/app/(keep)/topology-v2/lib/relative-time";

export function VmMetricsSummary({ metrics }: { metrics: VmMetrics }) {
  return (
    <dl
      className="grid grid-cols-2 gap-3 border-t border-slate-200 pt-1.5 text-xs dark:border-slate-700"
      aria-label="VM utilization at last pull"
    >
      <div
        className="flex items-center justify-between gap-1"
        title={`CPU usage across assigned vCPUs${metrics.window ? `, average over ${metrics.window}` : ""}. Snapshot at last pull.`}
      >
        <dt className="text-slate-500 dark:text-slate-400">CPU</dt>
        <dd className="font-medium tabular-nums">
          {formatVmPercent(metrics.cpuPercent)}
        </dd>
      </div>
      <div
        className="flex items-center justify-between gap-1"
        title="Guest RAM usage at last pull"
      >
        <dt className="text-slate-500 dark:text-slate-400">RAM</dt>
        <dd className="font-medium tabular-nums">
          {formatVmPercent(metrics.ramPercent)}
        </dd>
      </div>
    </dl>
  );
}

function usageColor(value: number): string {
  if (value >= 90) return "bg-red-500";
  if (value >= 75) return "bg-yellow-500";
  return "bg-tremor-brand";
}

function UsageTile({
  label,
  value,
  caption,
}: {
  label: string;
  value: number | null;
  caption: string;
}) {
  return (
    <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
      <dt className="text-xs text-slate-500 dark:text-slate-400">{label}</dt>
      <dd className="mt-1">
        <span className="text-xl font-semibold tabular-nums text-slate-900 dark:text-slate-50">
          {formatVmPercent(value)}
        </span>
        <div
          className="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800"
          role="meter"
          aria-label={`${label} usage`}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={value ?? undefined}
        >
          {value !== null && (
            <div
              className={`h-full rounded-full ${usageColor(value)}`}
              style={{ width: `${Math.min(value, 100)}%` }}
            />
          )}
        </div>
        <p className="mt-1.5 text-[11px] text-slate-400">{caption}</p>
      </dd>
    </div>
  );
}

export function VmMetricsDetails({ metrics }: { metrics: VmMetrics }) {
  const updated = metrics.updatedAt
    ? formatRelativeTime(metrics.updatedAt)
    : undefined;
  return (
    <div className="text-xs">
      <dl className="grid grid-cols-2 gap-3">
        <UsageTile
          label="CPU"
          value={metrics.cpuPercent}
          caption={
            metrics.window === "5m"
              ? "5-minute average"
              : metrics.window
                ? `${metrics.window} average`
                : "Average"
          }
        />
        <UsageTile
          label="RAM"
          value={metrics.ramPercent}
          caption="Latest measurement"
        />
      </dl>
      <dl className="mt-3 grid grid-cols-[1fr_auto] gap-y-1.5">
        <dt className="text-slate-500 dark:text-slate-400">Assigned vCPUs</dt>
        <dd className="text-right font-medium tabular-nums">
          {metrics.vcpus ?? "No data"}
        </dd>
        <dt className="text-slate-500 dark:text-slate-400">
          Maximum assigned RAM
        </dt>
        <dd className="text-right font-medium tabular-nums">
          {formatVmRam(metrics.ramCapacityBytes)}
        </dd>
      </dl>
      {metrics.updatedAt && updated && (
        <p className="mt-3 text-slate-400">
          Updated{" "}
          <time
            dateTime={metrics.updatedAt}
            title={new Date(metrics.updatedAt).toLocaleString("en-US")}
          >
            {updated}
          </time>
        </p>
      )}
    </div>
  );
}
