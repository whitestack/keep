export type TopologyFiltersValue = {
  vmNameRegex: string;
  hypervisorName: string;
  /** Empty means no limit. */
  maxVmsPerHypervisor: string;
};

// Lives outside the "use client" panel so the server page can use it too: both
// must request the same data for the first render.
export const DEFAULT_TOPOLOGY_FILTERS: TopologyFiltersValue = {
  vmNameRegex: "",
  hypervisorName: "",
  maxVmsPerHypervisor: "3",
};
