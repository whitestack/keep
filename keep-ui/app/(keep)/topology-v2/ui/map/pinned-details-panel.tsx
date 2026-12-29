import type { ReactNode } from "react";
import { Panel } from "@xyflow/react";

/** Floating card on the right of the map with a pinned node or connection. */
export function PinnedDetailsPanel({ children }: { children: ReactNode }) {
  return (
    // nowheel/nopan/nodrag: scrolling or dragging inside the card must not move the map.
    <Panel
      position="top-right"
      className="topology-card-enter nowheel nopan nodrag max-h-[calc(100%-30px)] overflow-y-auto rounded-xl shadow-xl ring-1 ring-black/5"
      data-testid="pinned-details-panel"
    >
      {children}
    </Panel>
  );
}
