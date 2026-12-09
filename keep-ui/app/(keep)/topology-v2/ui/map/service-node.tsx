import React, { useState } from "react";
import { Handle, NodeProps, Position } from "@xyflow/react";
import {
  autoPlacement,
  autoUpdate,
  FloatingPortal,
  offset,
  shift,
  useFloating,
} from "@floating-ui/react";
import { useRouter } from "next/navigation";
import { ServiceNodeType } from "@/app/(keep)/topology-v2/model/models";
import { clsx } from "clsx";
import { DynamicImageProviderIcon } from "@/components/ui";
import ServiceDetailsCard from "@/app/(keep)/topology-v2/ui/map/service-detail-card";
import {
  getResourceName,
  getResourceStatus,
  getResourceStatusDescription,
  RESOURCE_STATES,
} from "@/app/(keep)/topology-v2/lib/resource-state";
import { ResourceStatusBadge } from "@/app/(keep)/topology-v2/ui/map/resource-status-badge";
import { groupHeaderHeight } from "@/app/(keep)/topology-v2/ui/map/group-layout";
import { usePinnedNodeId } from "@/app/(keep)/topology-v2/ui/map/pinned-node-context";

const THRESHOLD = 5;

export function ServiceNode({
  id,
  data,
  selected,
}: NodeProps<ServiceNodeType>) {
  const router = useRouter();
  const [hovered, setHovered] = useState(false);
  // The pinned side card already shows this node's details.
  const isPinned = usePinnedNodeId() === id;
  const showDetails = hovered && !isPinned;
  const { refs, floatingStyles, placement, isPositioned } = useFloating({
    open: showDetails,
    strategy: "fixed",
    middleware: [
      offset(10),
      autoPlacement({ padding: 12 }),
      shift({ padding: 12 }),
    ],
    whileElementsMounted: (reference, floating, update) =>
      autoUpdate(reference, floating, update, { animationFrame: true }),
  });
  const name = getResourceName(data);
  const status = getResourceStatus(data);
  const category = data.category?.trim().toLowerCase();
  const serviceIdentifier = data.display_name?.trim() || data.service;

  const handleIncidentClick = () => {
    router.push(`/incidents?services=${encodeURIComponent(serviceIdentifier)}`);
  };

  const handleAlertClick = () => {
    const cel = `service==${JSON.stringify(serviceIdentifier)}`;
    router.push(`/alerts/feed?cel=${encodeURIComponent(cel)}`);
  };

  const incidentsCount = data.incidents ?? 0;
  const alertsCount = data.alerts ?? 0;
  const badgeColor =
    incidentsCount < THRESHOLD ? "bg-orange-500" : "bg-red-500";
  const childCount = data.childCount ?? 0;
  const isGroup = childCount > 0;
  // For groups only the header shows details, so hovering nested nodes doesn't.
  const hoverProps = {
    ref: refs.setReference,
    onMouseEnter: () => setHovered(true),
    onMouseLeave: () => setHovered(false),
  };

  const countBadge =
    incidentsCount > 0 ? (
      <span
        className={`absolute top-[-17px] right-[-20px] mt-2 mr-2 px-2 py-1 text-white text-[7px] leading-[7px] font-bold rounded-full ${badgeColor} hover:cursor-pointer`}
        onClick={handleIncidentClick}
      >
        {incidentsCount} {incidentsCount === 1 ? "incident" : "incidents"}
      </span>
    ) : alertsCount > 0 ? (
      <span
        className={`absolute top-[-17px] right-[-20px] mt-2 mr-2 px-2 py-1 text-white text-[7px] leading-[7px] font-bold rounded-full ${badgeColor} hover:cursor-pointer`}
        onClick={handleAlertClick}
      >
        {alertsCount} {alertsCount === 1 ? "alert" : "alerts"}
      </span>
    ) : null;

  const categoryIcon = (size: number, boxClassName: string) =>
    category && (
      <div
        className={clsx(
          "flex shrink-0 items-center justify-center rounded-lg bg-slate-100 ring-1 ring-inset ring-gray-200 dark:bg-blue-500/10 dark:ring-gray-700",
          boxClassName
        )}
        title={category}
      >
        <DynamicImageProviderIcon
          className="block object-contain"
          alt={category}
          height={size}
          width={size}
          title={category}
          src={`/icons/${category}-icon.svg`}
        />
      </div>
    );

  return (
    <>
      {isGroup ? (
        <div
          className={clsx(
            "h-full w-full rounded-2xl border-2 border-dashed border-slate-300 bg-slate-50/70 transition-colors dark:border-slate-600 dark:bg-slate-800/40 dark:text-slate-100",
            (selected || isPinned) && "border-tremor-brand"
          )}
          data-testid="hypervisor-group"
        >
          <div
            {...hoverProps}
            className="relative flex cursor-pointer items-center gap-3 rounded-t-2xl border-b border-slate-200 bg-white px-4 dark:border-slate-700 dark:bg-slate-900"
            style={{ height: groupHeaderHeight }}
          >
            {categoryIcon(24, "h-9 w-9")}
            <div className="min-w-0 flex-1">
              <strong
                className="block truncate text-base font-semibold leading-tight"
                title={name}
              >
                {name}
              </strong>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                {childCount} nested{" "}
                {childCount === 1 ? "resource" : "resources"}
              </span>
            </div>
            <ResourceStatusBadge
              status={status}
              title={getResourceStatusDescription(data)}
            />
            {countBadge}
          </div>
        </div>
      ) : (
        <div
          {...hoverProps}
          className={clsx(
            "relative flex h-full w-full cursor-pointer items-center gap-3 rounded-xl border-2 border-gray-200 bg-white px-3 shadow-md transition-colors dark:bg-slate-900 dark:text-slate-100",
            (selected || isPinned) && "border-tremor-brand"
          )}
          data-testid="service-node"
        >
          {categoryIcon(24, "h-9 w-9")}
          <strong
            className="min-w-0 flex-1 break-words text-sm font-semibold leading-tight line-clamp-2"
            title={name}
          >
            {name}
          </strong>
          <span
            className="h-2.5 w-2.5 shrink-0 rounded-full"
            style={{ backgroundColor: RESOURCE_STATES[status.state].color }}
            role="img"
            aria-label={`Resource status: ${status.label}`}
            title={getResourceStatusDescription(data)}
          />
          {countBadge}
        </div>
      )}

      {showDetails && (
        <FloatingPortal>
          <div
            ref={refs.setFloating}
            className="z-50"
            style={{
              ...floatingStyles,
              visibility: isPositioned ? "visible" : "hidden",
            }}
            data-placement={placement}
          >
            <ServiceDetailsCard service={data} />
          </div>
        </FloatingPortal>
      )}

      <>
        <Handle
          type="source"
          className={clsx(data.is_manual === true && "!opacity-100")}
          position={Position.Right}
          id="right"
        />
        <Handle
          type="target"
          className={clsx(data.is_manual === true && "!opacity-100")}
          position={Position.Left}
          id="left"
        />
      </>
    </>
  );
}
