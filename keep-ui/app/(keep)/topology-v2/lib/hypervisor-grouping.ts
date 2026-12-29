import type { TopologyService } from "@/app/(keep)/topology-v2/model/models";

/** Protocol the Whitecloud provider uses for the explicit VM -> hypervisor link. */
export const RUNS_ON_PROTOCOL = "runs_on";

/**
 * Never nested in a hypervisor even with a runs_on link: hypervisors are the
 * containers, and switches (with their ports) are shared by several hosts.
 * Switch ports and port channels go inside their leaf instead (see
 * `getSwitchParents`).
 */
const NEVER_NESTED = new Set([
  "hypervisor",
  "leaf",
  "switch-port",
  "port-channel",
]);

const category = (service?: TopologyService) =>
  service?.category?.trim().toLowerCase();

/**
 * Decide which hypervisor node contains each VM and port.
 *
 * - Instance: its `runs_on` dependency to a hypervisor; otherwise the single
 *   hypervisor all its ports are bound to (older providers / missing data).
 * - Port: the hypervisor it is bound to; otherwise the parent of the VM using it.
 * - Any other resource (e.g. the host's dataplanes, bonds and physical NICs):
 *   only through its `runs_on` dependency to a hypervisor. Switches and switch
 *   ports always stay outside.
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

  for (const service of services) {
    const type = category(service);
    if (type === "instance" || type === "port" || NEVER_NESTED.has(type ?? ""))
      continue;
    const runsOn = service.dependencies.find(
      (d) =>
        d.protocol === RUNS_ON_PROTOCOL && isHypervisor(String(d.serviceId))
    );
    if (runsOn) parents.set(String(service.id), String(runsOn.serviceId));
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
 * Decide which leaf switch node contains each switch-side resource.
 *
 * - Port channel: the leaf it links to.
 * - Switch port: the leaf it links to, directly or through its port channel.
 *
 * A resource linked to more than one leaf stays top-level rather than being
 * placed under a guessed switch.
 *
 * @returns map of child service id -> leaf service id
 */
export function getSwitchParents(
  services: TopologyService[]
): Map<string, string> {
  const byId = new Map(services.map((s) => [String(s.id), s]));
  const linked = (service: TopologyService, type: string) =>
    service.dependencies
      .map((d) => String(d.serviceId))
      .filter((id) => category(byId.get(id)) === type);
  const single = (ids: string[]) => {
    const unique = new Set(ids);
    return unique.size === 1 ? [...unique][0] : undefined;
  };

  const parents = new Map<string, string>();
  for (const service of services) {
    if (category(service) !== "port-channel") continue;
    const leaf = single(linked(service, "leaf"));
    if (leaf) parents.set(String(service.id), leaf);
  }
  for (const service of services) {
    if (category(service) !== "switch-port") continue;
    const viaPortChannels = linked(service, "port-channel").map((id) =>
      parents.get(id)
    );
    // Its port channel is not inside a single leaf: neither is the port.
    if (viaPortChannels.includes(undefined)) continue;
    const leaf = single([
      ...linked(service, "leaf"),
      ...(viaPortChannels as string[]),
    ]);
    if (leaf) parents.set(String(service.id), leaf);
  }
  return parents;
}

/**
 * An edge between a child and its own container is redundant once the child
 * is drawn inside it, in either direction (port -connected_to-> hypervisor,
 * VM -runs_on-> hypervisor, hypervisor -connected_to-> dataplane,
 * port channel -connected_to-> leaf).
 */
export function isContainmentEdge(
  sourceId: string,
  targetId: string,
  parents: Map<string, string>
): boolean {
  return (
    parents.get(sourceId) === targetId || parents.get(targetId) === sourceId
  );
}
