import type { Edge } from "@xyflow/react";
import type { TopologyNode } from "@/app/(keep)/topology-v2/model";

type Box = { x: number; y: number; width: number; height: number };
type Segment = {
  source: string;
  target: string;
  x1: number;
  y1: number;
  x2: number;
  y2: number;
};

const MAX_SWEEPS = 8;
// Work budget, in edge-pair tests (~0.5µs each): bounds the time on big
// maps while keeping the result deterministic (no clock involved).
const MAX_PAIR_TESTS = 400_000;

function sizeOf(node: TopologyNode) {
  return {
    width: (node.style?.width as number) ?? 0,
    height: (node.style?.height as number) ?? 0,
  };
}

function cross(
  ax: number,
  ay: number,
  bx: number,
  by: number,
  cx: number,
  cy: number
) {
  return (cy - ay) * (bx - ax) - (by - ay) * (cx - ax);
}

function crosses(a: Segment, b: Segment): boolean {
  if (
    a.source === b.source ||
    a.source === b.target ||
    a.target === b.source ||
    a.target === b.target
  ) {
    return false;
  }
  // Bounding boxes must overlap before the exact test.
  if (
    Math.max(a.x1, a.x2) < Math.min(b.x1, b.x2) ||
    Math.max(b.x1, b.x2) < Math.min(a.x1, a.x2) ||
    Math.max(a.y1, a.y2) < Math.min(b.y1, b.y2) ||
    Math.max(b.y1, b.y2) < Math.min(a.y1, a.y2)
  ) {
    return false;
  }
  const d1 = cross(a.x1, a.y1, a.x2, a.y2, b.x1, b.y1);
  const d2 = cross(a.x1, a.y1, a.x2, a.y2, b.x2, b.y2);
  const d3 = cross(b.x1, b.y1, b.x2, b.y2, a.x1, a.y1);
  const d4 = cross(b.x1, b.y1, b.x2, b.y2, a.x2, a.y2);
  return d1 * d2 < 0 && d3 * d4 < 0;
}

/** Number of pairs of edges (drawn right handle -> left handle) that cross. */
export function countCrossings(segments: Segment[]): number {
  let count = 0;
  for (let i = 0; i < segments.length; i++) {
    for (let j = i + 1; j < segments.length; j++) {
      if (crosses(segments[i], segments[j])) count++;
    }
  }
  return count;
}

/**
 * Reduce edge crossings of an already laid out topology.
 *
 * Nodes that share a column (same x, same parent and same size) swap their
 * vertical slots, ordered by the average height of the nodes they connect
 * to, wherever those are (inside or outside their hypervisor). Slots never
 * move, so group sizes and spacing stay as the layout computed them. Each
 * reorder is kept only if it does not add crossings, and the total work is
 * capped so big maps stay responsive.
 *
 * Positions are expected relative to the parent, as React Flow uses them.
 */
export function untangleLayout(
  nodes: TopologyNode[],
  edges: Edge[]
): TopologyNode[] {
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  const relative = new Map(nodes.map((n) => [n.id, { ...n.position }]));

  const absolute = (id: string): Box => {
    const node = nodeById.get(id)!;
    const pos = relative.get(id)!;
    const parent = node.parentId ? relative.get(node.parentId) : undefined;
    return {
      x: pos.x + (parent?.x ?? 0),
      y: pos.y + (parent?.y ?? 0),
      ...sizeOf(node),
    };
  };

  const layoutEdges = edges.filter(
    (e) =>
      e.source !== e.target && nodeById.has(e.source) && nodeById.has(e.target)
  );
  const segmentOf = (e: Edge): Segment => {
    const s = absolute(e.source);
    const t = absolute(e.target);
    return {
      source: e.source,
      target: e.target,
      x1: s.x + s.width,
      y1: s.y + s.height / 2,
      x2: t.x,
      y2: t.y + t.height / 2,
    };
  };
  const segments = layoutEdges.map(segmentOf);

  const neighbors = new Map<string, string[]>();
  for (const e of layoutEdges) {
    neighbors.set(e.source, [...(neighbors.get(e.source) ?? []), e.target]);
    neighbors.set(e.target, [...(neighbors.get(e.target) ?? []), e.source]);
  }

  // Columns of interchangeable nodes; groups (nodes with children) stay put.
  const parents = new Set(nodes.map((n) => n.parentId).filter(Boolean));
  const columns = new Map<string, string[]>();
  for (const node of nodes) {
    if (parents.has(node.id) || !neighbors.has(node.id)) continue;
    const { width, height } = sizeOf(node);
    const key = `${node.parentId ?? ""}|${Math.round(node.position.x)}|${width}x${height}`;
    columns.set(key, [...(columns.get(key) ?? []), node.id]);
  }
  const sortable = [...columns.values()].filter((c) => c.length > 1);
  if (sortable.length === 0) return nodes;

  // Counting all crossings is quadratic in edges: skip huge maps outright.
  let budget = MAX_PAIR_TESTS - (layoutEdges.length * layoutEdges.length) / 2;
  if (budget <= 0) return nodes;

  const edgeIndexesByNode = new Map<string, number[]>();
  layoutEdges.forEach((e, i) => {
    for (const id of [e.source, e.target]) {
      edgeIndexesByNode.set(id, [...(edgeIndexesByNode.get(id) ?? []), i]);
    }
  });
  // Crossings that involve at least one edge of the given nodes.
  const localCrossings = (ids: string[]) => {
    const local = new Set(ids.flatMap((id) => edgeIndexesByNode.get(id) ?? []));
    budget -= local.size * segments.length;
    let count = 0;
    local.forEach((i) => {
      segments.forEach((other, j) => {
        // Pairs where both edges are local are seen twice: count one.
        if (local.has(j) && j <= i) return;
        if (crosses(segments[i], other)) count++;
      });
    });
    return count;
  };

  let best = countCrossings(segments);
  const moveTo = (positions: Map<string, { x: number; y: number }>) => {
    positions.forEach((pos, id) => relative.set(id, pos));
    positions.forEach((_, id) =>
      edgeIndexesByNode.get(id)?.forEach((i) => {
        segments[i] = segmentOf(layoutEdges[i]);
      })
    );
  };
  // Give the `moved` nodes new slots and keep them if crossings drop (or,
  // with `keepTies`, stay equal). Returns whether crossings dropped.
  const tryOrder = (moved: string[], slots: number[], keepTies = false) => {
    if (budget <= 0) return false;
    const previous = new Map(moved.map((id) => [id, relative.get(id)!]));
    const before = localCrossings(moved);
    moveTo(
      new Map(moved.map((id, i) => [id, { ...relative.get(id)!, y: slots[i] }]))
    );
    const after = localCrossings(moved);
    if (after < before || (keepTies && after === before)) {
      best += after - before;
      return after < before;
    }
    moveTo(previous);
    return false;
  };
  const centerY = (id: string) => {
    const box = absolute(id);
    return box.y + box.height / 2;
  };

  for (let sweep = 0; sweep < MAX_SWEEPS && best > 0 && budget > 0; sweep++) {
    let improved = false;
    // Alternate the sweep direction, left -> right then right -> left.
    const ordered = [...sortable].sort((a, b) => {
      const d = absolute(a[0]).x - absolute(b[0]).x;
      return sweep % 2 === 0 ? d : -d;
    });
    for (const column of ordered) {
      const slots = column
        .map((id) => relative.get(id)!.y)
        .sort((a, b) => a - b);
      const current = () =>
        [...column].sort((a, b) => relative.get(a)!.y - relative.get(b)!.y);

      // 1. Barycenter: order by the average height of each node's neighbors.
      const barycenter = new Map(
        column.map((id) => {
          const ys = neighbors.get(id)!.map(centerY);
          return [id, ys.reduce((sum, y) => sum + y, 0) / ys.length];
        })
      );
      const byBarycenter = current().sort(
        (a, b) => barycenter.get(a)! - barycenter.get(b)!
      );
      improved = tryOrder(byBarycenter, slots, true) || improved;

      // 2. Transpose: swap neighbors in the column while that helps.
      const order = current();
      for (let i = 0; i + 1 < order.length && best > 0; i++) {
        const pair = [order[i + 1], order[i]];
        if (tryOrder(pair, [slots[i], slots[i + 1]])) {
          [order[i], order[i + 1]] = pair;
          improved = true;
        }
      }
    }
    if (!improved) break;
  }

  return nodes.map((node) => ({ ...node, position: relative.get(node.id)! }));
}
