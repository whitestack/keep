import { Panel } from "@xyflow/react";
import {
  RESOURCE_STATES,
  type ResourceState,
} from "@/app/(keep)/topology-v2/lib/resource-state";
import { resourceStateIcons } from "@/app/(keep)/topology-v2/ui/map/resource-status-badge";

const states = Object.keys(RESOURCE_STATES) as ResourceState[];

export function TopologyLegend() {
  return (
    <Panel position="bottom-right">
      {/* Collapsed by default: the colored dots alone hint at what it explains. */}
      <details className="group max-w-[280px] rounded-lg border border-slate-200 bg-white/90 text-xs text-slate-700 shadow-sm backdrop-blur dark:border-slate-700 dark:bg-slate-900/90 dark:text-slate-200">
        <summary className="flex cursor-pointer list-none items-center gap-2 px-3 py-1.5 font-medium [&::-webkit-details-marker]:hidden">
          <span className="flex items-center gap-1" aria-hidden="true">
            {states.map((state) => (
              <span
                key={state}
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: RESOURCE_STATES[state].color }}
              />
            ))}
          </span>
          Legend
        </summary>
        <div className="border-t border-slate-200 px-3 pb-3 pt-2 dark:border-slate-700">
          <ul
            className="grid grid-cols-2 gap-x-3 gap-y-2"
            aria-label="Resource state legend"
          >
            {states.map((state) => {
              const Icon = resourceStateIcons[state];
              return (
                <li key={state} className="flex items-center gap-1.5">
                  <Icon
                    className="h-4 w-4 shrink-0"
                    style={{ color: RESOURCE_STATES[state].color }}
                    aria-hidden="true"
                  />
                  {RESOURCE_STATES[state].label}
                </li>
              );
            })}
          </ul>
          <p className="mt-3 border-t border-slate-200 pt-2 text-slate-500 dark:border-slate-700 dark:text-slate-400">
            Gray connections are healthy or unknown; colored ones have an
            affected endpoint. States reflect the last provider pull.
          </p>
        </div>
      </details>
    </Panel>
  );
}
