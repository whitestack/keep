import type { Edge } from "@xyflow/react";
import type { TopologyNode } from "@/app/(keep)/topology-v2/model";
import {
  getEdgeFocus,
  getTopologyFocus,
} from "@/app/(keep)/topology-v2/ui/map/focus";

const node = (id: string, parentId?: string) =>
  ({
    id,
    parentId,
    type: "service",
    position: { x: 0, y: 0 },
    data: {},
  }) as unknown as TopologyNode;
const edge = (id: string, source: string, target: string): Edge => ({
  id,
  source,
  target,
});

// hv1 contains vm1 and vm2, hv2 contains vm3; vm1 -> port1 and vm3 -> port1.
const nodes = [
  node("hv1"),
  node("hv2"),
  node("vm1", "hv1"),
  node("vm2", "hv1"),
  node("vm3", "hv2"),
  node("port1"),
];
const edges = [
  edge("e1", "vm1", "port1"),
  edge("e2", "vm3", "port1"),
  edge("e3", "vm2", "hv2"),
];

describe("topology focus", () => {
  it("keeps the pinned node, its connections and their groups", () => {
    const focus = getTopologyFocus("port1", nodes, edges);
    expect([...focus.edgeIds].sort()).toEqual(["e1", "e2"]);
    expect([...focus.nodeIds].sort()).toEqual([
      "hv1",
      "hv2",
      "port1",
      "vm1",
      "vm3",
    ]);
  });

  it("includes nested children and their connections when a group is pinned", () => {
    const focus = getTopologyFocus("hv1", nodes, edges);
    expect([...focus.edgeIds].sort()).toEqual(["e1", "e3"]);
    expect(focus.nodeIds).toEqual(
      new Set(["hv1", "vm1", "vm2", "port1", "hv2"])
    );
    expect(focus.nodeIds.has("vm3")).toBe(false);
  });

  it("keeps an isolated node on its own", () => {
    const focus = getTopologyFocus("vm2", nodes, []);
    expect(focus.nodeIds).toEqual(new Set(["vm2", "hv1"]));
    expect(focus.edgeIds.size).toBe(0);
  });

  it("focuses a pinned edge, its endpoints and their groups", () => {
    const focus = getEdgeFocus(edges[0], nodes);
    expect(focus.edgeIds).toEqual(new Set(["e1"]));
    expect(focus.nodeIds).toEqual(new Set(["vm1", "port1", "hv1"]));
  });
});
