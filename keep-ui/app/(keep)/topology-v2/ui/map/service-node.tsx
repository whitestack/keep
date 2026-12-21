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
import { ResourceHoverCard } from "@/app/(keep)/topology-v2/ui/map/resource-hover-card";
import {
  getResourceName,
  getResourceStatus,
  getResourceStatusDescription,
  RESOURCE_STATES,
} from "@/app/(keep)/topology-v2/lib/resource-state";
import { groupHeaderHeight } from "@/app/(keep)/topology-v2/ui/map/group-layout";
import {
  getAlertsHref,
  getIncidentsHref,
  getServiceIdentifier,
} from "@/app/(keep)/topology-v2/lib/resource-links";
import { usePinnedNodeId } from "@/app/(keep)/topology-v2/ui/map/pinned-node-context";
import { PHYSICAL_RESOURCES } from "@/app/(keep)/topology-v2/ui/map/physical-resources";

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
  const physicalResource = PHYSICAL_RESOURCES.get(category ?? "");
  const PhysicalIcon = physicalResource?.icon;
  const categoryLabel = physicalResource?.label ?? category;
  const serviceIdentifier = getServiceIdentifier(data);

  const handleIncidentClick = () => {
    router.push(getIncidentsHref(serviceIdentifier));
  };

  const handleAlertClick = () => {
    router.push(getAlertsHref(serviceIdentifier));
  };

  const incidentsCount = data.incidents ?? 0;
  const alertsCount = data.alerts ?? 0;
  const childCount = data.childCount ?? 0;
  const isGroup = childCount > 0;
  // For groups only the header shows details, so hovering nested nodes doesn't.
  const hoverProps = {
    ref: refs.setReference,
    onMouseEnter: () => setHovered(true),
    onMouseLeave: () => setHovered(false),
  };

  // A small numeric badge; the hover card spells out the counts.
  const countBadge =
    incidentsCount > 0 || alertsCount > 0 ? (
      <button
        type="button"
        className={clsx(
          "absolute -right-2 -top-2 flex h-5 min-w-5 items-center justify-center rounded-full px-1 text-[10px] font-semibold leading-none text-white shadow-sm ring-2 ring-white dark:ring-slate-900",
          incidentsCount > 0
            ? incidentsCount < THRESHOLD
              ? "bg-orange-500"
              : "bg-red-500"
            : "bg-slate-400"
        )}
        onClick={incidentsCount > 0 ? handleIncidentClick : handleAlertClick}
        aria-label={
          incidentsCount > 0
            ? `${incidentsCount} ${incidentsCount === 1 ? "incident" : "incidents"}`
            : `${alertsCount} ${alertsCount === 1 ? "alert" : "alerts"}`
        }
      >
        {incidentsCount > 0 ? incidentsCount : alertsCount}
      </button>
    ) : null;

  const statusDot = (
    <span
      className="h-2.5 w-2.5 shrink-0 rounded-full"
      style={{ backgroundColor: RESOURCE_STATES[status.state].color }}
      role="img"
      aria-label={`Resource status: ${status.label}`}
      title={getResourceStatusDescription(data)}
    />
  );

  const categoryIcon = (size: number, boxClassName: string) =>
    category && (
      <div
        className={clsx(
          "flex shrink-0 items-center justify-center rounded-lg bg-slate-50 dark:bg-slate-800",
          boxClassName
        )}
        title={categoryLabel}
      >
        {PhysicalIcon ? (
          <PhysicalIcon
            className="text-slate-600 dark:text-slate-300"
            style={{ width: size, height: size }}
            role="img"
            aria-label={categoryLabel}
          />
        ) : (
          <DynamicImageProviderIcon
            className="block object-contain"
            alt={category}
            height={size}
            width={size}
            title={category}
            src={`/icons/${category}-icon.svg`}
          />
        )}
      </div>
    );

  return (
    <>
      {isGroup ? (
        <div
          className={clsx(
            "h-full w-full rounded-2xl border border-dashed border-slate-300 bg-slate-50/50 transition-colors dark:border-slate-700 dark:bg-slate-800/30 dark:text-slate-100",
            selected && "border-tremor-brand",
            isPinned &&
              "border-solid border-tremor-brand ring-2 ring-tremor-brand/20"
          )}
          data-testid="hypervisor-group"
        >
          <div
            {...hoverProps}
            className="relative flex cursor-pointer items-center gap-3 rounded-t-2xl border-b border-slate-200/70 bg-white/80 px-4 dark:border-slate-700 dark:bg-slate-900/80"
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
              <span className="text-xs text-slate-400">
                {childCount} {childCount === 1 ? "resource" : "resources"}
              </span>
            </div>
            {statusDot}
            {countBadge}
          </div>
        </div>
      ) : (
        <div
          {...hoverProps}
          className={clsx(
            "relative flex h-full w-full cursor-pointer items-center gap-3 rounded-xl border border-slate-200 bg-white px-3 shadow-sm transition-colors hover:border-slate-300 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:hover:border-slate-600",
            selected && "border-tremor-brand",
            isPinned &&
              "border-tremor-brand shadow-md ring-4 ring-tremor-brand/20 hover:border-tremor-brand"
          )}
          data-testid="service-node"
        >
          {categoryIcon(24, "h-9 w-9")}
          <strong
            className="min-w-0 flex-1 break-words text-sm font-medium leading-tight line-clamp-2"
            title={name}
          >
            {name}
          </strong>
          {statusDot}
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
            <ResourceHoverCard service={data} />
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
