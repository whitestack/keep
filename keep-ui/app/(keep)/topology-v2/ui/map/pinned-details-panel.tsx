import { Panel } from "@xyflow/react";
import type { TopologyService } from "@/app/(keep)/topology-v2/model/models";
import ServiceDetailsCard from "@/app/(keep)/topology-v2/ui/map/service-detail-card";

export function PinnedDetailsPanel({
  service,
  onClose,
}: {
  service: TopologyService;
  onClose: () => void;
}) {
  return (
    // nowheel/nopan/nodrag: scrolling or dragging inside the card must not move the map.
    <Panel
      position="top-right"
      className="topology-card-enter nowheel nopan nodrag max-h-[calc(100%-30px)] overflow-y-auto rounded-xl shadow-xl ring-1 ring-black/5"
      data-testid="pinned-details-panel"
    >
      <ServiceDetailsCard service={service} onClose={onClose} />
    </Panel>
  );
}
