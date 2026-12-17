import type {
  TopologyApplication,
  TopologyService,
} from "@/app/(keep)/topology-v2/model/models";

/**
 * Services and applications that can be found on the map right now.
 *
 * @param services services loaded in the map (already filtered by the backend)
 * @param selectedApplicationIds "Show application" selection; empty shows all
 */
export function getSearchableItems(
  services: TopologyService[],
  applications: TopologyApplication[],
  selectedApplicationIds: string[]
) {
  const visibleApplications =
    selectedApplicationIds.length === 0
      ? applications
      : applications.filter((app) => selectedApplicationIds.includes(app.id));
  const applicationServiceIds = new Set(
    visibleApplications.flatMap((app) => app.services.map((s) => String(s.id)))
  );
  const visibleServices =
    selectedApplicationIds.length === 0
      ? services
      : services.filter((s) => applicationServiceIds.has(String(s.id)));
  const visibleServiceIds = new Set(visibleServices.map((s) => String(s.id)));

  return {
    services: visibleServices,
    applications: visibleApplications.filter((app) =>
      app.services.some((s) => visibleServiceIds.has(String(s.id)))
    ),
  };
}
