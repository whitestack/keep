import type { TopologyService } from "@/app/(keep)/topology-v2/model/models";
import {
  getHypervisorParents,
  getSwitchParents,
} from "@/app/(keep)/topology-v2/lib/hypervisor-grouping";
import { getNodesAndEdgesFromTopologyData } from "@/app/(keep)/topology-v2/ui/map/getNodesAndEdgesFromTopologyData";
import { groupNodesByHypervisor } from "@/app/(keep)/topology-v2/ui/map/groupNodesByHypervisor";
import { getLayoutedElements } from "@/app/(keep)/topology-v2/ui/map/getLayoutedElements";
import {
  groupHeaderHeight,
  groupPadding,
} from "@/app/(keep)/topology-v2/ui/map/group-layout";

function service(
  id: string,
  category: string,
  deps: Array<[target: string, protocol: string]> = []
): TopologyService {
  return {
    id,
    service: id,
    display_name: id,
    description: "Status: ACTIVE",
    category,
    application_ids: [],
    applications: [],
    is_manual: false,
    dependencies: deps.map(([serviceId, protocol]) => ({
      id: `${id}->${serviceId}`,
      serviceId,
      serviceName: serviceId,
      protocol,
    })),
  };
}

// Mirrors the provider payload: VM -> port -> hypervisor.
const hv1 = service("hv1", "hypervisor");
const hv2 = service("hv2", "hypervisor");
const p80 = service("p80", "port", [["hv1", "connected_to"]]);
const p81 = service("p81", "port", [["hv2", "connected_to"]]);
const p82 = service("p82", "port", [["hv2", "connected_to"]]);
const vm2 = service("vm2", "instance", [["p80", "connected_to"]]);
const vm1 = service("vm1", "instance", [
  ["p81", "connected_to"],
  ["p82", "connected_to"],
]);

describe("getHypervisorParents", () => {
  it("derives VM and port parents through the port chain", () => {
    const parents = getHypervisorParents([hv1, hv2, p80, p81, p82, vm1, vm2]);
    expect(Object.fromEntries(parents)).toEqual({
      p80: "hv1",
      p81: "hv2",
      p82: "hv2",
      vm2: "hv1",
      vm1: "hv2",
    });
  });

  it("prefers an explicit runs_on link, also for VMs without ports", () => {
    const portless = service("vm3", "instance", [["hv1", "runs_on"]]);
    const parents = getHypervisorParents([hv1, hv2, portless]);
    expect(parents.get("vm3")).toBe("hv1");
  });

  it("leaves a VM top-level when its ports disagree and no runs_on exists", () => {
    const split = service("vm4", "instance", [
      ["p80", "connected_to"],
      ["p81", "connected_to"],
    ]);
    const parents = getHypervisorParents([hv1, hv2, p80, p81, split]);
    expect(parents.has("vm4")).toBe(false);
    expect(parents.get("p80")).toBe("hv1");
  });

  it("puts unbound ports inside their VM's hypervisor", () => {
    const unbound = service("p90", "port");
    const vm = service("vm5", "instance", [
      ["p90", "connected_to"],
      ["hv2", "runs_on"],
    ]);
    expect(getHypervisorParents([hv2, unbound, vm]).get("p90")).toBe("hv2");
  });
});

describe("groupNodesByHypervisor + getLayoutedElements", () => {
  const vm1RunsOn = service("vm1", "instance", [
    ["p81", "connected_to"],
    ["p82", "connected_to"],
    ["hv2", "runs_on"],
  ]);
  const services = [hv1, hv2, p80, p81, p82, vm1RunsOn, vm2];
  const { nodeMap, edgeMap } = getNodesAndEdgesFromTopologyData(
    services,
    new Map(),
    [],
    [],
    jest.fn()
  );
  const grouped = groupNodesByHypervisor(
    Array.from(nodeMap.values()),
    Array.from(edgeMap.values()),
    services
  );

  it("nests children and drops child -> own hypervisor edges", () => {
    const byId = new Map(grouped.nodes.map((n) => [n.id, n]));
    expect(byId.get("vm1")?.parentId).toBe("hv2");
    expect(byId.get("vm1")?.extent).toBe("parent");
    expect(byId.get("hv2")?.parentId).toBeUndefined();
    expect(byId.get("hv2")?.data.childCount).toBe(3);
    expect(byId.get("hv1")?.data.childCount).toBe(2);

    const edgeIds = grouped.edges.map((e) => e.id).sort();
    expect(edgeIds).toEqual(["vm1->p81", "vm1->p82", "vm2->p80"]);
  });

  it("orders parents first and fits children inside their parent", () => {
    const { nodes } = getLayoutedElements(grouped.nodes, grouped.edges);
    const index = new Map(nodes.map((n, i) => [n.id, i]));
    const byId = new Map(nodes.map((n) => [n.id, n]));

    for (const node of nodes) {
      if (!node.parentId) continue;
      expect(index.get(node.parentId)!).toBeLessThan(index.get(node.id)!);

      const parent = byId.get(node.parentId)!;
      const w = node.style!.width as number;
      const h = node.style!.height as number;
      expect(node.position.x).toBeGreaterThanOrEqual(groupPadding);
      expect(node.position.y).toBeGreaterThanOrEqual(
        groupHeaderHeight + groupPadding
      );
      expect(node.position.x + w).toBeLessThanOrEqual(
        (parent.style!.width as number) - groupPadding + 0.001
      );
      expect(node.position.y + h).toBeLessThanOrEqual(
        (parent.style!.height as number) - groupPadding + 0.001
      );
    }
    // VMs sit left of the ports they connect to.
    expect(byId.get("vm1")!.position.x).toBeLessThan(
      byId.get("p81")!.position.x
    );
  });
});

describe("physical resources", () => {
  // Mirrors physical_topology.py: hypervisor -> dataplane -> bond -> NIC ->
  // switch port -> port channel -> leaf, with host-scoped nodes linked back
  // via runs_on.
  const host = service("host", "hypervisor", [["dp", "connected_to"]]);
  const dp = service("dp", "dataplane", [
    ["bond", "connected_to"],
    ["host", "runs_on"],
  ]);
  const bond = service("bond", "bond", [
    ["nic", "connected_to"],
    ["host", "runs_on"],
  ]);
  const nic = service("nic", "physical-interface", [
    ["swp", "connected_to"],
    ["host", "runs_on"],
  ]);
  // Shared by every host: must stay outside even if a link points at a host.
  const swp = service("swp", "switch-port", [
    ["po", "connected_to"],
    ["host", "runs_on"],
  ]);
  const po = service("po", "port-channel", [
    ["leaf", "connected_to"],
    ["host", "runs_on"],
  ]);
  const leaf = service("leaf", "leaf", [["host", "runs_on"]]);
  const services = [host, dp, bond, nic, swp, po, leaf];

  it("nests host-scoped physical nodes and keeps switches outside", () => {
    const parents = getHypervisorParents(services);
    expect(parents.get("dp")).toBe("host");
    expect(parents.get("bond")).toBe("host");
    expect(parents.get("nic")).toBe("host");
    expect(parents.has("swp")).toBe(false);
    expect(parents.has("po")).toBe(false);
    expect(parents.has("leaf")).toBe(false);
  });

  it("does not nest physical nodes without a runs_on link", () => {
    const legacyDp = service("dp", "dataplane", [["bond", "connected_to"]]);
    expect(getHypervisorParents([host, legacyDp]).has("dp")).toBe(false);
  });

  it("keeps the VM port -> dataplane edge inside the hypervisor", () => {
    const port = service("port", "port", [
      ["host", "connected_to"],
      ["dp", "connected_to"],
    ]);
    const all = [...services, port];
    const { nodeMap, edgeMap } = getNodesAndEdgesFromTopologyData(
      all,
      new Map(),
      [],
      [],
      jest.fn()
    );
    const grouped = groupNodesByHypervisor(
      Array.from(nodeMap.values()),
      Array.from(edgeMap.values()),
      all
    );
    const ids = grouped.edges.map((e) => e.id);
    expect(ids).toContain("port->dp");
    expect(ids).not.toContain("port->host");
    expect(grouped.parents.get("port")).toBe("host");
  });

  it("drops containment edges in both directions only", () => {
    const { nodeMap, edgeMap } = getNodesAndEdgesFromTopologyData(
      services,
      new Map(),
      [],
      [],
      jest.fn()
    );
    const grouped = groupNodesByHypervisor(
      Array.from(nodeMap.values()),
      Array.from(edgeMap.values()),
      services
    );
    expect(grouped.edges.map((e) => e.id).sort()).toEqual([
      "bond->nic",
      "dp->bond",
      "leaf->host",
      "nic->swp",
      "po->host",
      "swp->host",
      "swp->po",
    ]);
  });
});

describe("leaf switches as containers", () => {
  const leafA = service("leafA", "leaf");
  const leafB = service("leafB", "leaf");
  const poA = service("poA", "port-channel", [["leafA", "connected_to"]]);
  const spA1 = service("spA1", "switch-port", [["poA", "connected_to"]]);
  const spA2 = service("spA2", "switch-port", [["poA", "connected_to"]]);
  // No port channel: straight to its leaf.
  const spB = service("spB", "switch-port", [["leafB", "connected_to"]]);
  // A port channel spanning two leaves (older providers): no single parent.
  const poAB = service("poAB", "port-channel", [
    ["leafA", "connected_to"],
    ["leafB", "connected_to"],
  ]);
  const spAB = service("spAB", "switch-port", [["poAB", "connected_to"]]);
  const host = service("host", "hypervisor");
  const nic = service("nic", "physical-interface", [
    ["spA1", "connected_to"],
    ["host", "runs_on"],
  ]);
  const services = [leafA, leafB, poA, spA1, spA2, spB, poAB, spAB, host, nic];

  it("nests port channels and switch ports in their leaf", () => {
    const parents = getSwitchParents(services);
    expect(parents.get("poA")).toBe("leafA");
    expect(parents.get("spA1")).toBe("leafA");
    expect(parents.get("spA2")).toBe("leafA");
    expect(parents.get("spB")).toBe("leafB");
    expect(parents.has("poAB")).toBe(false);
    expect(parents.has("spAB")).toBe(false);
    expect(parents.has("nic")).toBe(false);
  });

  it("keeps traffic edges and drops leaf containment edges", () => {
    const { nodeMap, edgeMap } = getNodesAndEdgesFromTopologyData(
      services,
      new Map(),
      [],
      [],
      jest.fn()
    );
    const grouped = groupNodesByHypervisor(
      Array.from(nodeMap.values()),
      Array.from(edgeMap.values()),
      services
    );
    const byId = new Map(grouped.nodes.map((n) => [n.id, n]));
    expect(byId.get("leafA")?.data.childCount).toBe(3);
    expect(byId.get("leafB")?.data.childCount).toBe(1);
    expect(byId.get("nic")?.parentId).toBe("host");

    expect(grouped.edges.map((e) => e.id).sort()).toEqual([
      "nic->spA1",
      "poAB->leafA",
      "poAB->leafB",
      "spA1->poA",
      "spA2->poA",
      "spAB->poAB",
    ]);

    // Laid out inside their leaf, which precedes them.
    const { nodes } = getLayoutedElements(grouped.nodes, grouped.edges);
    const index = new Map(nodes.map((n, i) => [n.id, i]));
    for (const id of ["poA", "spA1", "spA2"]) {
      expect(index.get("leafA")!).toBeLessThan(index.get(id)!);
    }
  });
});
