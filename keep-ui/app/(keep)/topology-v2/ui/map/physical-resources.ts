import {
  Cable,
  Combine,
  EthernetPort,
  GitMerge,
  Network,
  Router,
  type LucideIcon,
} from "lucide-react";

/** Presentation for physical categories emitted by the WhiteCloud provider. */
export const PHYSICAL_RESOURCES = new Map<
  string,
  { label: string; icon: LucideIcon }
>([
  ["dataplane", { label: "Dataplane", icon: Network }],
  ["bond", { label: "Bond", icon: GitMerge }],
  ["physical-interface", { label: "Physical interface", icon: Cable }],
  ["switch-port", { label: "Switch port", icon: EthernetPort }],
  ["port-channel", { label: "Port channel", icon: Combine }],
  ["leaf", { label: "Leaf switch", icon: Router }],
]);
