import type { TopologyService } from "@/app/(keep)/topology-v2/model/models";

/** Protocol the Whitecloud provider uses for the explicit VM -> hypervisor link. */
export const RUNS_ON_PROTOCOL = "runs_on";

const category = (service?: TopologyService) =>
  service?.category?.trim().toLowerCase();

/**
 * Decide which hypervisor node contains each VM and port.
 *
 * - Instance: its `runs_on` dependency to a hypervisor; otherwise the single
 *   hypervisor all its ports are bound to (older providers / missing data).
 * - Port: the hypervisor it is bound to; otherwise the parent of the VM using it.
 *
 * Ambiguous cases (VM ports on several hosts with no `runs_on`) stay top-level
 * rather than being placed under a guessed parent.
 *
 * @returns map of child service id -> hypervisor service id
 */
export function getHypervisorParents(
  services: TopologyService[]
): Map<string, string> {
  const byId = new Map(services.map((s) => [String(s.id), s]));
  const isHypervisor = (id: string) => category(byId.get(id)) === "hypervisor";

  const portHypervisor = new Map<string, string>();
  for (const service of services) {
    if (category(service) !== "port") continue;
    const hosts = new Set(
      service.dependencies.map((d) => String(d.serviceId)).filter(isHypervisor)
    );
    if (hosts.size === 1) {
      portHypervisor.set(String(service.id), [...hosts][0]);
    }
  }

  const parents = new Map<string, string>();
  const vmPorts = new Map<string, string[]>();

  for (const service of services) {
    if (category(service) !== "instance") continue;
    const id = String(service.id);
    const ports = service.dependencies
      .map((d) => String(d.serviceId))
      .filter((depId) => category(byId.get(depId)) === "port");
    vmPorts.set(id, ports);

    const runsOn = service.dependencies.find(
      (d) =>
        d.protocol === RUNS_ON_PROTOCOL && isHypervisor(String(d.serviceId))
    );
    if (runsOn) {
      parents.set(id, String(runsOn.serviceId));
      continue;
    }
    const hosts = new Set(
      ports
        .map((portId) => portHypervisor.get(portId))
        .filter((h): h is string => !!h)
    );
    if (hosts.size === 1) {
      parents.set(id, [...hosts][0]);
    }
  }

  for (const [portId, hypervisorId] of portHypervisor) {
    parents.set(portId, hypervisorId);
  }
  // Unbound ports follow the VM that uses them.
  for (const [vmId, ports] of vmPorts) {
    const vmParent = parents.get(vmId);
    if (!vmParent) continue;
    for (const portId of ports) {
      if (!parents.has(portId)) parents.set(portId, vmParent);
    }
  }

  return parents;
}

/**
 * An edge from a child to its own container is redundant once the child is
 * drawn inside it (port -connected_to-> hypervisor, VM -runs_on-> hypervisor).
 */
export function isContainmentEdge(
  sourceId: string,
  targetId: string,
  parents: Map<string, string>
): boolean {
  return parents.get(sourceId) === targetId;
}
