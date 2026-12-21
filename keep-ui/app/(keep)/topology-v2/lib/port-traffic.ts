import type { TopologyService } from "@/app/(keep)/topology-v2/model/models";
import {
  getResourceName,
  parseDescription,
} from "@/app/(keep)/topology-v2/lib/resource-state";

export type PortTraffic = {
  interfaceLabel: "Virtual interface" | "Physical interface";
  portName: string;
  receivedBps: number | null;
  transmittedBps: number | null;
  window: string | null;
  updatedAt: string | null;
};

export function isTrafficField(key: string): boolean {
  return key.trim().toLowerCase().startsWith("traffic ");
}

function parseRate(value: string | undefined): number | null {
  if (!value?.trim()) return null;
  const rate = Number(value);
  return Number.isFinite(rate) && rate >= 0 ? rate : null;
}

/** Read RX/TX from the endpoint that reported the measurements. */
export function getPortTraffic(
  service: TopologyService
): PortTraffic | undefined {
  const category = service.category?.trim().toLowerCase();
  const isPhysicalPort =
    category === "physical-interface" || category === "switch-port";
  if (category !== "port" && !isPhysicalPort) return undefined;

  const fields = Object.fromEntries(
    Object.entries(parseDescription(service.description)).map(
      ([key, value]) => [key.toLowerCase(), value]
    )
  );
  const receivedBps = parseRate(fields["traffic rx bps"]);
  const transmittedBps = parseRate(fields["traffic tx bps"]);
  // Physical inventory can be present before an exporter reports traffic.
  if (isPhysicalPort && receivedBps === null && transmittedBps === null) {
    return undefined;
  }

  const updatedAt = fields["traffic updated at"];
  return {
    interfaceLabel: isPhysicalPort ? "Physical interface" : "Virtual interface",
    portName: getResourceName(service),
    receivedBps,
    transmittedBps,
    window: /^[1-9]\d*(ms|s|m|h|d|w|y)$/.test(fields["traffic window"] ?? "")
      ? fields["traffic window"]
      : null,
    updatedAt:
      updatedAt && Number.isFinite(Date.parse(updatedAt)) ? updatedAt : null,
  };
}

/** Whether a connection has at least one measured direction to show. */
export function hasTrafficMeasurement(traffic?: PortTraffic): boolean {
  return (
    !!traffic &&
    (traffic.receivedBps !== null || traffic.transmittedBps !== null)
  );
}

export function formatBitrate(rate: number | null): string {
  if (rate === null || !Number.isFinite(rate) || rate < 0)
    return "No traffic data";
  if (rate > 0 && rate < 0.01) return "<0.01 bps";
  const units = ["bps", "kbps", "Mbps", "Gbps", "Tbps"];
  let scaled = rate;
  let index = 0;
  while (scaled >= 999.995 && index < units.length - 1) {
    scaled /= 1000;
    index++;
  }
  return `${new Intl.NumberFormat("en", {
    maximumFractionDigits: 2,
    notation: scaled >= 1e6 ? "scientific" : "standard",
  }).format(scaled)} ${units[index]}`;
}
