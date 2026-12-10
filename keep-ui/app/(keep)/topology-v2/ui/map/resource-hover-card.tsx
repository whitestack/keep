import type { TopologyService } from "@/app/(keep)/topology-v2/model/models";
import {
  getResourceName,
  getResourceStatus,
  RESOURCE_STATES,
} from "@/app/(keep)/topology-v2/lib/resource-state";
import { getVmMetrics } from "@/app/(keep)/topology-v2/lib/vm-metrics";
import { PHYSICAL_RESOURCES } from "@/app/(keep)/topology-v2/ui/map/physical-resources";
import { VmMetricsSummary } from "@/app/(keep)/topology-v2/ui/map/vm-metrics";

type Props = {
  service: TopologyService & { incidents?: number; alerts?: number };
};

/** Quick glance shown on hover; the full details open on click. */
export function ResourceHoverCard({ service }: Props) {
  const name = getResourceName(service);
  const status = getResourceStatus(service);
  const category = service.category?.trim().toLowerCase() || "resource";
  const type = PHYSICAL_RESOURCES.get(category)?.label ?? category;
  const vmMetrics = getVmMetrics(service);
  const incidents = service.incidents ?? 0;
  const alerts = service.alerts ?? 0;

  return (
    <div className="w-60 rounded-lg border border-slate-200 bg-white p-3 text-xs text-slate-700 shadow-lg dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200">
      <h3 className="truncate text-sm font-semibold text-slate-900 dark:text-slate-50">
        {name}
      </h3>
      <div className="mt-1 flex items-center gap-1.5 text-slate-500 dark:text-slate-400">
        <span className="inline-block first-letter:uppercase">{type}</span>
        <span aria-hidden="true">·</span>
        <span
          className="h-2 w-2 rounded-full"
          style={{ backgroundColor: RESOURCE_STATES[status.state].color }}
          aria-hidden="true"
        />
        <span>{status.label}</span>
      </div>
      {vmMetrics && (
        <div className="mt-2">
          <VmMetricsSummary metrics={vmMetrics} />
        </div>
      )}
      {(incidents > 0 || alerts > 0) && (
        <p className="mt-2 border-t border-slate-200 pt-1.5 dark:border-slate-700">
          {incidents > 0 && (
            <span className="font-medium text-red-600 dark:text-red-400">
              {incidents} {incidents === 1 ? "incident" : "incidents"}
            </span>
          )}
          {incidents > 0 && alerts > 0 && " · "}
          {alerts > 0 && (
            <span className="font-medium text-orange-600 dark:text-orange-400">
              {alerts} {alerts === 1 ? "alert" : "alerts"}
            </span>
          )}
        </p>
      )}
      <p className="mt-2 text-[11px] text-slate-400">Click for details</p>
    </div>
  );
}
