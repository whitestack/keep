"use client";

import {
  Bell,
  Boxes,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Monitor,
  Plug,
  Server,
  Siren,
  X,
} from "lucide-react";
import Link from "next/link";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { Badge } from "@tremor/react";
import { clsx } from "clsx";
import { TopologyService } from "@/app/(keep)/topology-v2/model/models";
import {
  getResourceName,
  getResourceStatus,
  getResourceStatusDescription,
  parseDescription,
} from "@/app/(keep)/topology-v2/lib/resource-state";
import { ResourceStatusBadge } from "@/app/(keep)/topology-v2/ui/map/resource-status-badge";
import { isTrafficField } from "@/app/(keep)/topology-v2/lib/port-traffic";
import {
  getVmMetrics,
  isVmMetricsField,
} from "@/app/(keep)/topology-v2/lib/vm-metrics";
import { VmMetricsDetails } from "@/app/(keep)/topology-v2/ui/map/vm-metrics";
import { getColorForUUID } from "@/app/(keep)/topology-v2/lib/badge-colors";
import {
  getAlertsHref,
  getIncidentsHref,
  getServiceIdentifier,
} from "@/app/(keep)/topology-v2/lib/resource-links";
import { PHYSICAL_RESOURCES } from "@/app/(keep)/topology-v2/ui/map/physical-resources";

type Props = {
  service: TopologyService;
  /** When set, the card is pinned: it shows a close button and actions. */
  onClose?: () => void;
};

const VISIBLE_ATTRIBUTES = 6;

function getFallbackIcon(type: string) {
  if (type === "port") return Plug;
  if (type === "instance") return Monitor;
  if (type === "hypervisor") return Server;
  return Boxes;
}

/** Same category icon as the map node, with a generic one as fallback. */
function ResourceIcon({ type }: { type: string }) {
  const [failed, setFailed] = useState(false);
  // Physical WhiteCloud categories have their own icon instead of an SVG file.
  const PhysicalIcon = PHYSICAL_RESOURCES.get(type)?.icon;
  const Fallback = getFallbackIcon(type);
  return (
    <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-slate-50 text-slate-500 dark:bg-slate-800 dark:text-slate-300">
      {PhysicalIcon ? (
        <PhysicalIcon className="h-6 w-6" aria-hidden="true" />
      ) : failed ? (
        <Fallback className="h-5 w-5" aria-hidden="true" />
      ) : (
        // eslint-disable-next-line @next/next/no-img-element
        <img
          src={`/icons/${type}-icon.svg`}
          alt=""
          className="h-6 w-6 object-contain"
          onError={() => setFailed(true)}
        />
      )}
    </div>
  );
}

function Section({
  title,
  aside,
  children,
}: {
  title: string;
  aside?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="border-t border-slate-200 px-4 py-3 dark:border-slate-700">
      <h3 className="mb-2 flex items-center text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
        {title}
        {aside && (
          <span className="ml-auto font-normal normal-case tracking-normal">
            {aside}
          </span>
        )}
      </h3>
      {children}
    </section>
  );
}

function isIdentifier(key: string): boolean {
  return /\b(id|uuid|mac|ip)\b/i.test(key);
}

function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timeout = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(timeout);
  }, [copied]);
  return (
    <button
      type="button"
      aria-label={`Copy ${label}`}
      title={copied ? "Copied" : "Copy"}
      onClick={() =>
        navigator.clipboard?.writeText(value).then(() => setCopied(true))
      }
      className="shrink-0 rounded p-0.5 text-slate-400 opacity-0 transition hover:bg-slate-100 hover:text-slate-700 focus-visible:opacity-100 group-hover:opacity-100 dark:hover:bg-slate-800 dark:hover:text-slate-200"
    >
      {copied ? (
        <Check className="h-3.5 w-3.5 text-emerald-600" />
      ) : (
        <Copy className="h-3.5 w-3.5" />
      )}
    </button>
  );
}

function ActionLink({
  href,
  icon: Icon,
  label,
  count,
}: {
  href: string;
  icon: typeof Bell;
  label: string;
  count?: number;
}) {
  return (
    <Link
      href={href}
      className="flex flex-1 items-center justify-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:border-slate-300 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
    >
      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
      {label}
      {count !== undefined && count > 0 && (
        <span className="rounded-full bg-slate-100 px-1.5 text-[10px] tabular-nums dark:bg-slate-800">
          {count}
        </span>
      )}
    </Link>
  );
}

export default function ServiceDetailsCard({ service, onClose }: Props) {
  const [expanded, setExpanded] = useState(false);

  const fields = useMemo(
    () => parseDescription(service.description),
    [service.description]
  );

  const type = service.category?.trim().toLowerCase() || "resource";
  const typeLabel = PHYSICAL_RESOURCES.get(type)?.label ?? type;
  const status = getResourceStatus(service, fields);
  const name = getResourceName(service, fields);
  const vmMetrics = getVmMetrics(service);
  const identifier = getServiceIdentifier(service);
  const attributes = Object.entries(fields).filter(
    ([key]) => !isTrafficField(key) && !isVmMetricsField(key)
  );

  return (
    <article className="w-[400px] max-w-[calc(100vw-32px)] rounded-xl border border-slate-200 bg-white text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200">
      <header className="sticky top-0 z-10 flex items-center gap-3 rounded-t-xl bg-white/95 px-4 py-3 backdrop-blur dark:bg-slate-900/95">
        <ResourceIcon type={type} />
        <div className="min-w-0 flex-1">
          <h2
            className="truncate text-base font-semibold tracking-tight text-slate-900 dark:text-slate-50"
            title={name}
          >
            {name}
          </h2>
          <p className="text-xs text-slate-500 first-letter:uppercase dark:text-slate-400">
            {typeLabel}
          </p>
        </div>
        <ResourceStatusBadge
          status={status}
          title={getResourceStatusDescription(service, fields)}
        />
        {onClose && (
          <button
            type="button"
            onClick={onClose}
            aria-label="Close details"
            title="Close (Esc)"
            className="shrink-0 rounded-md p-1 text-slate-400 transition-colors hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          >
            <X className="h-4 w-4" />
          </button>
        )}
      </header>

      {vmMetrics && (
        <Section title="Utilization">
          <VmMetricsDetails metrics={vmMetrics} />
        </Section>
      )}

      {service.applications?.length > 0 && (
        <Section title="Applications">
          <div className="flex flex-wrap gap-1">
            {service.applications.map((app) => (
              <Badge key={app.id} color={getColorForUUID(app.id)}>
                {app.name}
              </Badge>
            ))}
          </div>
        </Section>
      )}

      {attributes.length > 0 && (
        <Section title="Attributes" aside={attributes.length}>
          <dl>
            {attributes
              .slice(0, expanded ? undefined : VISIBLE_ATTRIBUTES)
              .map(([key, value]) => (
                <div
                  key={key}
                  className="group flex min-w-0 items-center justify-between gap-3 border-b border-slate-100 py-1.5 last:border-0 dark:border-slate-800"
                >
                  <dt className="shrink-0 text-xs text-slate-500 dark:text-slate-400">
                    {key}
                  </dt>
                  <dd className="flex min-w-0 items-center gap-1">
                    <span
                      className={clsx(
                        "min-w-0 break-all text-right text-xs font-medium text-slate-900 dark:text-slate-100",
                        isIdentifier(key) && "font-mono text-[11px]"
                      )}
                      title={value}
                    >
                      {value || "—"}
                    </span>
                    {value && isIdentifier(key) && (
                      <CopyButton value={value} label={key} />
                    )}
                  </dd>
                </div>
              ))}
          </dl>

          {attributes.length > VISIBLE_ATTRIBUTES && (
            <button
              type="button"
              onClick={() => setExpanded(!expanded)}
              className="mt-2 flex w-full items-center justify-center gap-1 rounded-md py-1.5 text-xs font-medium text-slate-500 transition-colors hover:bg-slate-50 hover:text-slate-900 dark:hover:bg-slate-800 dark:hover:text-slate-100"
            >
              {expanded ? "Show less" : `Show all ${attributes.length}`}
              {expanded ? (
                <ChevronUp className="h-3.5 w-3.5" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" />
              )}
            </button>
          )}
        </Section>
      )}

      {onClose && (
        <footer className="flex gap-2 border-t border-slate-200 px-4 py-3 dark:border-slate-700">
          <ActionLink
            href={getAlertsHref(identifier)}
            icon={Bell}
            label="View alerts"
            count={service.alerts}
          />
          <ActionLink
            href={getIncidentsHref(identifier)}
            icon={Siren}
            label="View incidents"
            count={service.incidents}
          />
        </footer>
      )}
    </article>
  );
}
