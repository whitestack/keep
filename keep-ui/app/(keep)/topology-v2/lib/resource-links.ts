import type { TopologyService } from "@/app/(keep)/topology-v2/model/models";

/** Name that incidents and alerts use to reference the resource. */
export function getServiceIdentifier(
  service: Pick<TopologyService, "display_name" | "service">
): string {
  return service.display_name?.trim() || service.service;
}

export function getIncidentsHref(identifier: string): string {
  return `/incidents?services=${encodeURIComponent(identifier)}`;
}

export function getAlertsHref(identifier: string): string {
  const cel = `service==${JSON.stringify(identifier)}`;
  return `/alerts/feed?cel=${encodeURIComponent(cel)}`;
}
