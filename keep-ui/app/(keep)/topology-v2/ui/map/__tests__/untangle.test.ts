import type { Edge } from "@xyflow/react";
import type { TopologyNode } from "@/app/(keep)/topology-v2/model";
import { untangleLayout } from "@/app/(keep)/topology-v2/ui/map/untangle";

function node(
  id: string,
  x: number,
  y: number,
  extra: Partial<TopologyNode> = {}
): TopologyNode {
  return {
    id,
    type: "service",
    position: { x, y },
    style: { width: 220, height: 64 },
    data: {},
    ...extra,
  } as TopologyNode;
}

const edge = (source: string, target: string): Edge => ({
  id: `${source}->${target}`,
  source,
  target,
});

const yOf = (nodes: TopologyNode[]) =>
  Object.fromEntries(nodes.map((n) => [n.id, n.position.y]));

describe("untangleLayout", () => {
  it("swaps nodes in a column to remove a crossing", () => {
    const nodes = [
      node("a1", 0, 0),
      node("a2", 0, 100),
      node("b1", 400, 0),
      node("b2", 400, 100),
    ];
    const result = yOf(
      untangleLayout(nodes, [edge("a1", "b2"), edge("a2", "b1")])
    );

    // Only slots are exchanged: the occupied heights are the same.
    // No crossing: a1 is above a2 exactly when b2 is above b1.
    expect(result.a1 < result.a2).toBe(result.b2 < result.b1);
    expect([result.a1, result.a2].sort()).toEqual([0, 100]);
    expect([result.b1, result.b2].sort()).toEqual([0, 100]);
  });

  it("orders a hypervisor's children by the nodes they connect to outside", () => {
    const nodes = [
      node("hv", 0, 0, { style: { width: 268, height: 300 } }),
      node("nic1", 24, 96, { parentId: "hv" }),
      node("nic2", 24, 196, { parentId: "hv" }),
      node("top", 600, 96),
      node("bottom", 600, 196),
    ];
    const result = yOf(
      untangleLayout(nodes, [edge("nic1", "bottom"), edge("nic2", "top")])
    );

    expect(result.nic2).toBeLessThan(result.nic1);
    expect(result.top).toBeLessThan(result.bottom);
    expect(result.hv).toBe(0);
  });

  it("leaves an uncrossed layout untouched", () => {
    const nodes = [
      node("a1", 0, 0),
      node("a2", 0, 100),
      node("b1", 400, 0),
      node("b2", 400, 100),
    ];
    const result = untangleLayout(nodes, [edge("a1", "b1"), edge("a2", "b2")]);
    expect(yOf(result)).toEqual(yOf(nodes));
  });
});
