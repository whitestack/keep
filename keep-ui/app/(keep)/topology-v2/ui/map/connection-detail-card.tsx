"use client";

import { ArrowDown, ArrowLeftRight, ArrowUp, Cable, X } from "lucide-react";
import { formatBitrate } from "@/app/(keep)/topology-v2/lib/port-traffic";
import { formatRelativeTime } from "@/app/(keep)/topology-v2/lib/relative-time";
import { RESOURCE_STATES } from "@/app/(keep)/topology-v2/lib/resource-state";
import { DetailsSection } from "@/app/(keep)/topology-v2/ui/map/details-section";
import { ResourceStatusBadge } from "@/app/(keep)/topology-v2/ui/map/resource-status-badge";
import type { ResourceConnectionData } from "@/app/(keep)/topology-v2/ui/map/resource-status-edge";

type Endpoint = { id: string; name: string; status: string };

type Props = {
  data: ResourceConnectionData & {
    traffic: NonNullable<ResourceConnectionData["traffic"]>;
  };
  sourceId: string;
  targetId: string;
  onClose: () => void;
  /** Pins one of the connected resources instead of the connection. */
  onSelectNode: (id: string) => void;
};

function TrafficTile({
  label,
  icon: Icon,
  rate,
}: {
  label: string;
  icon: typeof ArrowDown;
  rate: number | null;
}) {
  return (
    <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
      <dt className="flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400">
        <Icon className="h-3.5 w-3.5" aria-hidden="true" />
        {label}
      </dt>
      <dd className="mt-1 text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-50">
        {formatBitrate(rate)}
      </dd>
    </div>
  );
}

function EndpointButton({
  endpoint,
  onSelect,
}: {
  endpoint: Endpoint;
  onSelect: (id: string) => void;
}) {
  return (
    <button
      type="button"
      onClick={() => onSelect(endpoint.id)}
      title="Show resource details"
      className="flex w-full min-w-0 items-center justify-between gap-3 rounded-md px-2 py-1.5 text-left transition-colors hover:bg-slate-50 dark:hover:bg-slate-800"
    >
      <span className="min-w-0 truncate text-xs font-medium text-slate-900 dark:text-slate-100">
        {endpoint.name}
      </span>
      <span className="shrink-0 text-xs text-slate-500 dark:text-slate-400">
        {endpoint.status}
      </span>
    </button>
  );
}

/** Pinned details of a connection that reports interface traffic. */
export function ConnectionDetailsCard({
  data,
  sourceId,
  targetId,
  onClose,
  onSelectNode,
}: Props) {
  const { traffic } = data;
  const Icon =
    traffic.interfaceLabel === "Physical interface" ? Cable : ArrowLeftRight;
  const updated = traffic.updatedAt
    ? formatRelativeTime(traffic.updatedAt)
    : undefined;

  return (
    <article className="w-[400px] max-w-[calc(100vw-32px)] rounded-xl border border-slate-200 bg-white text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200">
      <header className="sticky top-0 z-10 flex items-center gap-3 rounded-t-xl bg-white/95 px-4 py-3 backdrop-blur dark:bg-slate-900/95">
        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-slate-50 text-slate-500 dark:bg-slate-800 dark:text-slate-300">
          <Icon className="h-5 w-5" aria-hidden="true" />
        </div>
        <div className="min-w-0 flex-1">
          <h2
            className="truncate text-base font-semibold tracking-tight text-slate-900 dark:text-slate-50"
            title={traffic.portName}
          >
            {traffic.portName}
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {traffic.interfaceLabel} connection
          </p>
        </div>
        <ResourceStatusBadge
          status={{
            state: data.state,
            label: RESOURCE_STATES[data.state].label,
          }}
          title="Inferred from the connected resources, not measured link health"
        />
        <button
          type="button"
          onClick={onClose}
          aria-label="Close details"
          title="Close (Esc)"
          className="shrink-0 rounded-md p-1 text-slate-400 transition-colors hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
        >
          <X className="h-4 w-4" />
        </button>
      </header>

      <DetailsSection title="Traffic">
        <dl className="grid grid-cols-2 gap-3 text-xs">
          <TrafficTile
            label="Received"
            icon={ArrowDown}
            rate={traffic.receivedBps}
          />
          <TrafficTile
            label="Transmitted"
            icon={ArrowUp}
            rate={traffic.transmittedBps}
          />
        </dl>
        <p className="mt-3 text-xs text-slate-400">
          {traffic.window ? `Average over ${traffic.window}` : "Latest sample"}
          {traffic.updatedAt && updated && (
            <>
              {" · Updated "}
              <time
                dateTime={traffic.updatedAt}
                title={new Date(traffic.updatedAt).toLocaleString("en-US")}
              >
                {updated}
              </time>
            </>
          )}
        </p>
      </DetailsSection>

      <DetailsSection title="Endpoints">
        <EndpointButton
          endpoint={{
            id: sourceId,
            name: data.sourceName,
            status: data.sourceStatus,
          }}
          onSelect={onSelectNode}
        />
        <div className="flex justify-center text-slate-300 dark:text-slate-600">
          <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
        </div>
        <EndpointButton
          endpoint={{
            id: targetId,
            name: data.targetName,
            status: data.targetStatus,
          }}
          onSelect={onSelectNode}
        />
      </DetailsSection>

      <p className="border-t border-slate-200 px-4 py-3 text-[11px] text-slate-400 dark:border-slate-700">
        The connection status is inferred from the connected resources, not
        measured link health.
      </p>
    </article>
  );
}
