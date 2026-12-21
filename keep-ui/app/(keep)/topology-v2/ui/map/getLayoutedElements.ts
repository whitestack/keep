import { TopologyNode } from "@/app/(keep)/topology-v2/model";
import { Edge, Position } from "@xyflow/react";
import dagre, { graphlib } from "@dagrejs/dagre";
import { nodeHeight, nodeWidth } from "@/app/(keep)/topology-v2/ui/map/styles";
import {
  groupHeaderHeight,
  groupPadding,
} from "@/app/(keep)/topology-v2/ui/map/group-layout";
import { untangleLayout } from "@/app/(keep)/topology-v2/ui/map/untangle";

type Size = { width: number; height: number };
type Point = { x: number; y: number };

function getLeafSize(_node: TopologyNode): Size {
  return { width: nodeWidth, height: nodeHeight };
}

/**
 * Run dagre on a flat graph and return each node's top-left corner.
 * Edges whose endpoints are not in `sizes` are ignored.
 */
function runDagre(
  sizes: Map<string, Size>,
  edges: Array<[string, string]>,
  options: { nodesep: number; ranksep: number }
): Map<string, Point> {
  const graph = new graphlib.Graph({});
  graph.setDefaultEdgeLabel(() => ({}));
  graph.setGraph({ rankdir: "LR", ...options });

  sizes.forEach((size, id) => graph.setNode(id, { ...size }));
  edges.forEach(([source, target]) => {
    if (sizes.has(source) && sizes.has(target)) {
      graph.setEdge(source, target);
    }
  });

  dagre.layout(graph);

  const positions = new Map<string, Point>();
  let nodesWithCorruptedY = 0;
  sizes.forEach((size, id) => {
    const gNode = graph.node(id);
    // Dagre has a bug returning NaN for y positions,
    // which causes the nodes to be positioned incorrectly
    // I didn't manage to find the root cause, so here is a "dirty" fix.
    // Fix for https://github.com/keephq/keep/issues/4455
    if (Number.isNaN(gNode.y)) {
      gNode.y = ((gNode.rank ?? 0) + nodesWithCorruptedY) * nodeHeight * 1.5;
      nodesWithCorruptedY++;
    }
    positions.set(id, {
      x: gNode.x - size.width / 2,
      y: gNode.y - size.height / 2,
    });
  });
  return positions;
}

/**
 * Layout supporting one level of nesting (hypervisor -> VMs/ports):
 * 1. each parent's children are laid out on their own and the parent is
 *    sized to fit them (child positions are relative to the parent);
 * 2. top-level nodes (parents + ungrouped nodes) are laid out, with edges
 *    between children of different parents lifted to the parent level.
 *
 * Parents are returned before their children, as React Flow requires.
 */
export function getLayoutedElements(nodes: TopologyNode[], edges: Edge[]) {
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  const childrenByParent = new Map<string, TopologyNode[]>();
  for (const node of nodes) {
    if (node.parentId && nodeById.has(node.parentId)) {
      const siblings = childrenByParent.get(node.parentId) ?? [];
      siblings.push(node);
      childrenByParent.set(node.parentId, siblings);
    }
  }
  const edgePairs = edges.map((e): [string, string] => [e.source, e.target]);

  const sizes = new Map<string, Size>();
  const relativePositions = new Map<string, Point>();

  // 1. Lay out each group's children and size the group around them.
  childrenByParent.forEach((children, parentId) => {
    const childSizes = new Map(
      children.map((child) => {
        const size = getLeafSize(child);
        sizes.set(child.id, size);
        return [child.id, size];
      })
    );
    const positions = runDagre(childSizes, edgePairs, {
      nodesep: 30,
      ranksep: 80,
    });

    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    positions.forEach((pos, id) => {
      const size = childSizes.get(id)!;
      minX = Math.min(minX, pos.x);
      minY = Math.min(minY, pos.y);
      maxX = Math.max(maxX, pos.x + size.width);
      maxY = Math.max(maxY, pos.y + size.height);
    });
    positions.forEach((pos, id) => {
      relativePositions.set(id, {
        x: pos.x - minX + groupPadding,
        y: pos.y - minY + groupHeaderHeight + groupPadding,
      });
    });
    sizes.set(parentId, {
      width: Math.max(nodeWidth, maxX - minX + groupPadding * 2),
      height: maxY - minY + groupHeaderHeight + groupPadding * 2,
    });
  });

  // 2. Lay out top-level nodes; lift child edges to their top-level ancestor.
  const topLevelId = (id: string) => {
    const parentId = nodeById.get(id)?.parentId;
    return parentId && nodeById.has(parentId) ? parentId : id;
  };
  const topLevelSizes = new Map<string, Size>();
  for (const node of nodes) {
    if (topLevelId(node.id) !== node.id) continue;
    if (!sizes.has(node.id)) sizes.set(node.id, getLeafSize(node));
    topLevelSizes.set(node.id, sizes.get(node.id)!);
  }
  const liftedEdges = new Map<string, [string, string]>();
  for (const [source, target] of edgePairs) {
    const s = topLevelId(source);
    const t = topLevelId(target);
    if (s !== t) liftedEdges.set(`${s}->${t}`, [s, t]);
  }
  const topLevelPositions = runDagre(topLevelSizes, [...liftedEdges.values()], {
    nodesep: 50,
    ranksep: 200,
  });

  const placed = nodes.map((node): TopologyNode => {
    const size = sizes.get(node.id)!;
    return {
      ...node,
      position:
        relativePositions.get(node.id) ?? topLevelPositions.get(node.id)!,
      style: { ...node.style, width: size.width, height: size.height },
      targetPosition: Position.Left,
      sourcePosition: Position.Right,
    };
  });

  // Dagre lays out each hypervisor on its own: reorder nodes within their
  // columns now that every edge, inside or across groups, is placed.
  const layouted = untangleLayout(placed, edges);

  // React Flow needs parents to precede their children in the array.
  const isChild = (n: TopologyNode) => relativePositions.has(n.id);
  return {
    nodes: [
      ...layouted.filter((n) => !isChild(n)),
      ...layouted.filter(isChild),
    ],
    edges,
  };
}
