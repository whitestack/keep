import type { Edge } from "@xyflow/react";
import type {
  TopologyNode,
  TopologyService,
} from "@/app/(keep)/topology-v2/model";
import {
  getHypervisorParents,
  isContainmentEdge,
} from "@/app/(keep)/topology-v2/lib/hypervisor-grouping";

/**
 * Nest VM and port nodes inside their hypervisor node (React Flow sub-flows).
 *
 * Sets `parentId`/`extent` on children, `childCount` on hypervisors that contain
 * something, and drops child -> own-hypervisor edges since nesting already
 * shows that relation. Positions are left to `getLayoutedElements`.
 */
export function groupNodesByHypervisor(
  nodes: TopologyNode[],
  edges: Edge[],
  services: TopologyService[]
): { nodes: TopologyNode[]; edges: Edge[]; parents: Map<string, string> } {
  const nodeIds = new Set(nodes.map((n) => n.id));
  const parents = new Map(
    [...getHypervisorParents(services)].filter(
      ([child, parent]) => nodeIds.has(child) && nodeIds.has(parent)
    )
  );

  const childCount = new Map<string, number>();
  for (const parent of parents.values()) {
    childCount.set(parent, (childCount.get(parent) ?? 0) + 1);
  }

  const groupedNodes = nodes.map((node): TopologyNode => {
    const parentId = parents.get(node.id);
    const count = childCount.get(node.id);
    return {
      ...node,
      ...(parentId ? { parentId, extent: "parent" as const } : {}),
      ...(count ? { data: { ...node.data, childCount: count } } : {}),
    };
  });

  return {
    nodes: groupedNodes,
    edges: edges.filter(
      (edge) => !isContainmentEdge(edge.source, edge.target, parents)
    ),
    parents,
  };
}
