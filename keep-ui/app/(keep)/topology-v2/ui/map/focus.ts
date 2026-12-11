import type { Edge } from "@xyflow/react";
import type { TopologyNode } from "@/app/(keep)/topology-v2/model";

export type TopologyFocus = { nodeIds: Set<string>; edgeIds: Set<string> };

/**
 * What stays highlighted while a node is pinned: the node (with its nested
 * children when it is a group), its direct connections and their endpoints,
 * plus the groups containing any of those so containers aren't dimmed.
 */
export function getTopologyFocus(
  pinnedId: string,
  nodes: TopologyNode[],
  edges: Edge[]
): TopologyFocus {
  const focus = new Set([pinnedId]);
  for (const node of nodes) {
    if (node.parentId === pinnedId) focus.add(node.id);
  }

  const nodeIds = new Set(focus);
  const edgeIds = new Set<string>();
  for (const edge of edges) {
    if (focus.has(edge.source) || focus.has(edge.target)) {
      edgeIds.add(edge.id);
      nodeIds.add(edge.source);
      nodeIds.add(edge.target);
    }
  }

  addAncestors(nodeIds, nodes);
  return { nodeIds, edgeIds };
}

/** While an edge is pinned: the edge, its two endpoints and their groups. */
export function getEdgeFocus(edge: Edge, nodes: TopologyNode[]): TopologyFocus {
  const nodeIds = new Set([edge.source, edge.target]);
  addAncestors(nodeIds, nodes);
  return { nodeIds, edgeIds: new Set([edge.id]) };
}

/** Keep the groups containing focused nodes visible too. */
function addAncestors(nodeIds: Set<string>, nodes: TopologyNode[]) {
  const parentOf = new Map(
    nodes.flatMap((n) => (n.parentId ? [[n.id, n.parentId] as const] : []))
  );
  for (const id of [...nodeIds]) {
    let parent = parentOf.get(id);
    while (parent && !nodeIds.has(parent)) {
      nodeIds.add(parent);
      parent = parentOf.get(parent);
    }
  }
}
