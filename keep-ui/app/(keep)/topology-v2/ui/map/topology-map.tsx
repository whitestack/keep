"use client";
import React, {
  ElementType,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Edge,
  ReactFlow,
  ReactFlowInstance,
  ReactFlowProvider,
  applyNodeChanges,
  applyEdgeChanges,
  NodeChange,
  EdgeChange,
  FitViewOptions,
  addEdge,
  reconnectEdge,
} from "@xyflow/react";
import { ServiceNode } from "@/app/(keep)/topology-v2/ui/map/service-node";
import { Button, Card, MultiSelect, MultiSelectItem } from "@tremor/react";
import {
  ArrowUpRightIcon,
  ArrowDownTrayIcon,
  ArrowUpTrayIcon,
  EllipsisHorizontalIcon,
} from "@heroicons/react/24/outline";
import "@/app/(keep)/topology-v2/ui/map/topology.css";
import Loading from "@/app/(keep)/loading";
import { Link } from "@/components/ui";
import { useRouter } from "next/navigation";
import { useTopologySearchContext } from "@/app/(keep)/topology-v2/TopologySearchContext";
import { ApplicationNode } from "@/app/(keep)/topology-v2/ui/map/application-node";
import { ManageSelection } from "@/app/(keep)/topology-v2/ui/map/manage-selection";
import {
  useTopology,
  useTopologyApplications,
  TopologyApplication,
  TopologyNode,
  TopologyService,
  TopologyServiceMinimal,
  TopologyApplicationMinimal,
} from "@/app/(keep)/topology-v2/model";
import { TopologySearchAutocomplete } from "@/app/(keep)/topology-v2/ui/TopologySearchAutocomplete";
import "@xyflow/react/dist/style.css";
import { getLayoutedElements } from "@/app/(keep)/topology-v2/ui/map/getLayoutedElements";
import { getNodesAndEdgesFromTopologyData } from "@/app/(keep)/topology-v2/ui/map/getNodesAndEdgesFromTopologyData";
import { groupNodesByHypervisor } from "@/app/(keep)/topology-v2/ui/map/groupNodesByHypervisor";
import { ResourceStatusEdge } from "@/app/(keep)/topology-v2/ui/map/resource-status-edge";
import { TopologyLegend } from "@/app/(keep)/topology-v2/ui/map/topology-legend";
import { PinnedNodeContext } from "@/app/(keep)/topology-v2/ui/map/pinned-node-context";
import { PinnedDetailsPanel } from "@/app/(keep)/topology-v2/ui/map/pinned-details-panel";
import {
  getEdgeFocus,
  getTopologyFocus,
} from "@/app/(keep)/topology-v2/ui/map/focus";
import ServiceDetailsCard from "@/app/(keep)/topology-v2/ui/map/service-detail-card";
import { hasTrafficMeasurement } from "@/app/(keep)/topology-v2/lib/port-traffic";
import { ConnectionDetailsCard } from "@/app/(keep)/topology-v2/ui/map/connection-detail-card";
import type { ResourceConnectionData } from "@/app/(keep)/topology-v2/ui/map/resource-status-edge";
import { clsx } from "clsx";
import { useIncidents } from "@/utils/hooks/useIncidents";
import { EdgeBase, Connection } from "@xyflow/system";
import { AddEditNodeSidePanel } from "@/app/(keep)/topology-v2/ui/map/AddEditNodeSidePanel";
import { useApi } from "@/shared/lib/hooks/useApi";
import {
  DropdownMenu,
  EmptyStateCard,
  ErrorComponent,
  showErrorToast,
  showSuccessToast,
} from "@/shared/ui";
import { downloadFileFromString } from "@/shared/lib/downloadFileFromString";
import { PlusIcon } from "@heroicons/react/20/solid";
import { TbTopologyRing } from "react-icons/tb";
import { useAlerts } from "@/entities/alerts/model";
import { TopologyFilters } from "@/app/(keep)/topology-v2/topology-filter-panel";
import {
  DEFAULT_TOPOLOGY_FILTERS,
  type TopologyFiltersValue,
} from "@/app/(keep)/topology-v2/lib/topology-filters";
import { getSearchableItems } from "@/app/(keep)/topology-v2/lib/search-options";

const defaultFitViewOptions: FitViewOptions = {
  padding: 0.1,
  minZoom: 0.3,
};

type TrafficConnectionData = ResourceConnectionData & {
  traffic: NonNullable<ResourceConnectionData["traffic"]>;
};
type TrafficEdge = Edge<TrafficConnectionData> & {
  data: TrafficConnectionData;
};

function hasTraffic(edge: Edge): edge is TrafficEdge {
  return hasTrafficMeasurement(
    (edge.data as ResourceConnectionData | undefined)?.traffic
  );
}

// Half the pinned card width plus its margin, in screen pixels.
const PINNED_CARD_OFFSET = 210;

const nodeTypes = { service: ServiceNode, application: ApplicationNode };
const edgeTypes = { resourceStatus: ResourceStatusEdge };

type TopologyMapProps = {
  topologyServices?: TopologyService[];
  topologyApplications?: TopologyApplication[];
  selectedApplicationIds?: string[];
  providerIds?: string[];
  services?: string[];
  environment?: string;
  isVisible?: boolean;
  standalone?: boolean;
  filters?: TopologyFiltersValue;
  onFiltersChange?: (filters: TopologyFiltersValue) => void;
};

interface MenuItem {
  icon: ElementType;
  label: string;
  onClick: () => void;
}

export function TopologyMap({
  topologyServices: initialTopologyServices,
  topologyApplications: initialTopologyApplications,
  selectedApplicationIds: initialSelectedApplicationIds,
  providerIds,
  services,
  environment,
  isVisible = true,
  standalone = false,
  filters,
  onFiltersChange,
}: TopologyMapProps) {
  const [initiallyFitted, setInitiallyFitted] = useState(false);

  const {
    topologyData,
    isLoading,
    error,
    mutate: mutateTopologyData,
  } = useTopology({
    providerIds,
    services,
    environment,
    vmNameRegex: filters?.vmNameRegex,
    hypervisorName: filters?.hypervisorName,
    maxVmsPerHypervisor: filters?.maxVmsPerHypervisor,
    initialData: initialTopologyServices,
  });
  const { applications, mutate: mutateApplications } = useTopologyApplications({
    initialData: initialTopologyApplications,
  });
  const router = useRouter();

  const {
    selectedObjectId,
    setSelectedObjectId,
    selectedApplicationIds,
    setSelectedApplicationIds,
  } = useTopologySearchContext();

  // if initialSelectedApplicationIds is provided, set it as selectedApplicationIds
  useEffect(() => {
    if (initialSelectedApplicationIds) {
      setSelectedApplicationIds(initialSelectedApplicationIds);
    }
  }, [initialSelectedApplicationIds, setSelectedApplicationIds]);

  const [isSidePanelOpen, setIsSidePanelOpen] = useState<boolean>(false);
  // Node whose details stay pinned in the floating card on the right.
  const [pinnedNodeId, setPinnedNodeId] = useState<string | null>(null);
  // Connection with traffic metrics pinned in the same card (exclusive with a node).
  const [pinnedEdgeId, setPinnedEdgeId] = useState<string | null>(null);

  const applicationMap = useMemo(() => {
    const map = new Map<string, TopologyApplication>();
    applications.forEach((app) => {
      map.set(app.id, app);
    });
    return map;
  }, [applications]);

  // The search bar only suggests what can be focused on the map.
  const searchableItems = useMemo(
    () =>
      getSearchableItems(
        topologyData ?? [],
        applications,
        selectedApplicationIds
      ),
    [topologyData, applications, selectedApplicationIds]
  );

  // State for nodes and edges
  const [nodes, setNodes] = useState<TopologyNode[]>([]);
  const [edges, setEdges] = useState<Edge[]>([]);

  const reactFlowInstanceRef = useRef<ReactFlowInstance<
    TopologyNode,
    Edge
  > | null>(null);

  const highlightNodes = useCallback((nodeIds: string[]) => {
    setNodes((nds) =>
      nds.map((n) => {
        return {
          ...n,
          selected: nodeIds.includes(n.id),
        };
      })
    );
  }, []);

  const handleFileUpload = async (
    event: React.ChangeEvent<HTMLInputElement>
  ) => {
    if (!event.target.files) {
      return;
    }
    const file = event.target.files[0];
    if (!file) return;

    const formData = new FormData();
    formData.set("file", file);

    try {
      const response = await api.request("/topology/import", {
        method: "POST",
        body: formData,
      });
      showSuccessToast("Topology imported Successfully!");
      mutateApplications();
      mutateTopologyData();
    } catch (error) {
      showErrorToast(error, "Error uploading file");
    }
  };

  const handleImportTopology = () => {
    const confirm = window.confirm(
      "Current topology will be completely replaced. Do you want to continue?"
    );
    if (confirm) {
      document.getElementById("fileInput")?.click();
    }
  };

  const menuItems: MenuItem[] = [
    {
      label: "Import",
      icon: ArrowUpTrayIcon,
      onClick: handleImportTopology,
    },
    {
      label: "Export",
      icon: ArrowDownTrayIcon,
      onClick: async () => {
        try {
          const response = await api.get("/topology/export", {
            headers: {
              Accept: "application/x-yaml",
            },
          });
          downloadFileFromString({
            data: response,
            filename: "topology-export.yaml",
            contentType: "application/x-yaml",
          });
        } catch (error) {
          showErrorToast(error, "Error exporting topology");
        }
      },
    },
  ];

  const fitViewToServices = useCallback((serviceIds: string[]) => {
    const nodesToFit: TopologyNode[] = [];
    for (const id of serviceIds) {
      const node = reactFlowInstanceRef.current?.getNode(id);
      if (node) {
        nodesToFit.push(node);
      }
    }
    // setTimeout is used to be sure that reactFlow will handle the fitView correctly
    setTimeout(() => {
      reactFlowInstanceRef.current?.fitView({
        padding: 0.2,
        nodes: nodesToFit,
        duration: 300,
        maxZoom: 1,
      });
    }, 0);
  }, []);

  const onNodesChange = useCallback((changes: NodeChange<TopologyNode>[]) => {
    setNodes((nds) => applyNodeChanges(changes, nds));
  }, []);

  const getServiceById = useCallback(
    (_id: string) => {
      return topologyData?.find((service) => {
        return service.id === _id;
      });
    },
    [topologyData]
  );

  // Looked up from topologyData so the card refreshes with the data and
  // closes itself when the node is gone (e.g. filtered out).
  const pinnedService = pinnedNodeId ? getServiceById(pinnedNodeId) : undefined;
  // Incident/alert counts are computed on the node data, not the service.
  const pinnedNodeData = nodes.find((n) => n.id === pinnedNodeId)?.data as
    | Pick<TopologyService, "incidents" | "alerts">
    | undefined;

  // Looked up from the current edges so the card refreshes with the data.
  const pinnedEdge = pinnedEdgeId
    ? edges.find(
        (e): e is TrafficEdge => e.id === pinnedEdgeId && hasTraffic(e)
      )
    : undefined;

  // Whether the map is shifted left to make room for the details card.
  const shiftedForCardRef = useRef(false);

  /** Center a flow point in the area left of the details card, keeping the zoom. */
  const centerBesideCard = useCallback((x: number, y: number) => {
    const instance = reactFlowInstanceRef.current;
    if (!instance) return;
    shiftedForCardRef.current = true;
    const { zoom } = instance.getViewport();
    instance.setCenter(x + PINNED_CARD_OFFSET / zoom, y, {
      zoom,
      duration: 300,
    });
  }, []);

  const getNodeCenter = useCallback((id: string) => {
    const internal = reactFlowInstanceRef.current?.getInternalNode(id);
    if (!internal) return undefined;
    const { x, y } = internal.internals.positionAbsolute;
    return {
      x: x + (internal.measured.width ?? 0) / 2,
      y: y + (internal.measured.height ?? 0) / 2,
    };
  }, []);

  const pinNode = useCallback(
    (id: string) => {
      setPinnedEdgeId(null);
      setPinnedNodeId(id);
      const center = getNodeCenter(id);
      if (center) centerBesideCard(center.x, center.y);
    },
    [getNodeCenter, centerBesideCard]
  );

  const onNodeClick = useCallback(
    (_: React.MouseEvent, node: TopologyNode) => {
      if (node.type === "service") pinNode(node.id);
    },
    [pinNode]
  );

  // Only connections with measured traffic have details worth pinning.
  const onEdgeClick = useCallback(
    (_: React.MouseEvent, edge: Edge) => {
      if (!hasTraffic(edge)) return;
      setPinnedNodeId(null);
      setPinnedEdgeId(edge.id);
      const source = getNodeCenter(edge.source);
      const target = getNodeCenter(edge.target);
      if (source && target) {
        centerBesideCard((source.x + target.x) / 2, (source.y + target.y) / 2);
      }
    },
    [getNodeCenter, centerBesideCard]
  );

  // Fade everything not connected to the pinned node or connection.
  const focus = useMemo(() => {
    if (pinnedService && pinnedNodeId)
      return getTopologyFocus(pinnedNodeId, nodes, edges);
    if (pinnedEdge) return getEdgeFocus(pinnedEdge, nodes);
    return null;
  }, [pinnedService, pinnedNodeId, pinnedEdge, nodes, edges]);
  const displayedNodes = useMemo(
    () =>
      focus
        ? nodes.map((n) => ({
            ...n,
            className: clsx(
              n.className,
              !focus.nodeIds.has(n.id) && "topology-dimmed"
            ),
          }))
        : nodes,
    [nodes, focus]
  );
  const displayedEdges = useMemo(
    () =>
      focus
        ? edges.map((e) => ({
            ...e,
            className: clsx(
              e.className,
              focus.edgeIds.has(e.id) ? "topology-focused" : "topology-dimmed"
            ),
          }))
        : edges,
    [edges, focus]
  );

  const closePinnedDetails = useCallback(() => {
    setPinnedNodeId(null);
    setPinnedEdgeId(null);
    // Undo only the card offset, keeping any pan or zoom made meanwhile.
    const instance = reactFlowInstanceRef.current;
    if (!shiftedForCardRef.current || !instance) return;
    shiftedForCardRef.current = false;
    const viewport = instance.getViewport();
    instance.setViewport(
      { ...viewport, x: viewport.x + PINNED_CARD_OFFSET },
      { duration: 300 }
    );
  }, []);

  useEffect(() => {
    if (!pinnedNodeId && !pinnedEdgeId) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") closePinnedDetails();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [pinnedNodeId, pinnedEdgeId, closePinnedDetails]);

  const api = useApi();
  const edgeReconnectSuccessful = useRef(true);

  const onConnect = useCallback(
    async (params: EdgeBase | Connection) => {
      const sourceService = getServiceById(params.source);
      const targetService = getServiceById(params.target);
      if (
        sourceService?.is_manual === true &&
        targetService?.is_manual === true
      ) {
        setEdges((eds) => addEdge(params, eds));
        try {
          const response = await api.post("/topology/dependency", {
            service_id: sourceService.id,
            depends_on_service_id: targetService.id,
          });
          mutateTopologyData();
        } catch (error) {
          const edgeIdToRevert = `xy-edge__${sourceService.id}right-${targetService.id}left`;
          setEdges((eds) => eds.filter((e) => e.id !== edgeIdToRevert));
          showErrorToast(
            error,
            `Error while adding connection from ${params.source} to ${params.target}: ${error}`
          );
        }
      }
    },
    [api, getServiceById, mutateTopologyData]
  );

  const onReconnectStart = useCallback(() => {
    edgeReconnectSuccessful.current = false;
  }, []);

  const onReconnect = useCallback(
    async (oldEdge: EdgeBase, newConnection: Connection) => {
      edgeReconnectSuccessful.current = true;
      if (
        getServiceById(oldEdge.source)?.is_manual === false ||
        getServiceById(oldEdge.target)?.is_manual === false ||
        getServiceById(newConnection.source)?.is_manual === false ||
        getServiceById(newConnection.target)?.is_manual === false
      ) {
        return;
      }
      if (
        oldEdge.source === newConnection.source &&
        oldEdge.target === newConnection.target
      ) {
        return;
      } else {
        setEdges((els) => reconnectEdge(oldEdge, newConnection, els));
        try {
          const response = await api.put("/topology/dependency", {
            id: oldEdge.id,
            service_id: newConnection.source,
            depends_on_service_id: newConnection.target,
          });
          mutateTopologyData();
        } catch (error) {
          setEdges((eds) => eds.filter((e) => e.id !== oldEdge.id));
          setEdges((eds) => addEdge(oldEdge, eds));
          showErrorToast(
            error,
            `Error while adding (re)connection from ${newConnection.source} to ${newConnection.target}`
          );
        }
      }
    },
    [api, mutateTopologyData, getServiceById]
  );

  const getEdgeIdBySourceTarget = useCallback(
    (source: string, target: string) => {
      const sourceNode = topologyData?.find((node) => node.id === source);
      const edge = sourceNode?.dependencies.find(
        (deps) => deps.serviceId === target
      );
      return edge?.id;
    },
    [topologyData]
  );

  const onReconnectEnd = useCallback(
    async (_: MouseEvent | TouchEvent, edge: Edge) => {
      if (
        getServiceById(edge.source)?.is_manual === false ||
        getServiceById(edge.target)?.is_manual === false
      ) {
        return;
      }

      if (!edgeReconnectSuccessful.current) {
        setEdges((eds) => eds.filter((e) => e.id !== edge.id));
        try {
          const edgeId = getEdgeIdBySourceTarget(edge.source, edge.target);
          const response = await api.delete(`/topology/dependency/${edgeId}`);
          mutateTopologyData();
          // setEdges((eds) => eds.filter((e) => e.id !== edge.id));
        } catch (error) {
          setEdges((eds) => addEdge(edge, eds));
          showErrorToast(
            error,
            `Failed to delete connection from ${edge.source} to ${edge.target}`
          );
        }
      }
      edgeReconnectSuccessful.current = true;
    },
    [mutateTopologyData, getEdgeIdBySourceTarget, api, getServiceById]
  );

  const onEdgesChange = useCallback(
    (changes: EdgeChange[]) =>
      setEdges((eds) => applyEdgeChanges(changes, eds)),
    []
  );

  const handleSelectFromSearch = useCallback(
    ({
      value,
    }: {
      value: TopologyServiceMinimal | TopologyApplicationMinimal;
    }) => {
      if ("service" in value) {
        setSelectedObjectId(value.id);
      } else {
        const application = applicationMap.get(value.id);
        if (application) {
          setSelectedObjectId(application.id);
        }
      }
    },
    [applicationMap, setSelectedObjectId]
  );

  // if the topology is not visible on first load, we need to fit the view manually
  useEffect(
    function fallbackFitView() {
      if (!isVisible || initiallyFitted) return;
      setTimeout(() => {
        reactFlowInstanceRef.current?.fitView(defaultFitViewOptions);
      }, 0);
      setInitiallyFitted(true);
    },
    [isVisible, initiallyFitted]
  );

  useEffect(() => {
    if (!isVisible || !selectedObjectId || selectedObjectId === "") {
      return;
    }
    const node = reactFlowInstanceRef.current?.getNode(selectedObjectId);
    if (node) {
      highlightNodes([selectedObjectId]);
      fitViewToServices([selectedObjectId]);
      setSelectedObjectId(null);
      return;
    }
    const application = applicationMap.get(selectedObjectId);
    if (!application) {
      return;
    }
    const serviceIds = application.services.map((s) => s.id.toString());
    highlightNodes(serviceIds);
    fitViewToServices(serviceIds);
    setSelectedObjectId(null);
  }, [
    isVisible,
    applicationMap,
    fitViewToServices,
    highlightNodes,
    selectedObjectId,
    setSelectedObjectId,
  ]);

  // Node ids + parent assignments of the last layout; a change re-runs layout.
  const previousLayoutKey = useRef<string>("");

  const { data: allIncidents } = useIncidents({});
  const { useLastAlerts } = useAlerts();
  const { data: allAlerts } = useLastAlerts(undefined);

  useEffect(
    function createAndSetLayoutedNodesAndEdges() {
      if (!topologyData) {
        return;
      }

      const { nodeMap, edgeMap } = getNodesAndEdgesFromTopologyData(
        topologyData,
        applicationMap,
        allIncidents?.items ?? [],
        allAlerts ?? [],
        mutateTopologyData
      );

      const {
        nodes: newNodes,
        edges: newEdges,
        parents,
      } = groupNodesByHypervisor(
        Array.from(nodeMap.values()),
        Array.from(edgeMap.values()),
        topologyData
      );

      // Same nodes in the same groups: keep positions, only refresh data.
      const layoutKey = newNodes
        .map((n) => `${n.id}>${parents.get(n.id) ?? ""}`)
        .sort()
        .join("|");

      if (
        previousLayoutKey.current &&
        previousLayoutKey.current === layoutKey
      ) {
        setEdges((previous) => {
          const previousById = new Map(previous.map((edge) => [edge.id, edge]));
          return newEdges.map((edge) => ({
            ...edge,
            hidden: previousById.get(edge.id)?.hidden,
            selected: previousById.get(edge.id)?.selected,
          }));
        });
        setNodes((prevNodes) =>
          prevNodes.map((n) => {
            const newNode = newNodes.find((nn) => nn.id === n.id);
            if (newNode) {
              // Update node, but keep the position
              return { ...n, data: newNode.data };
            }
            return n;
          })
        );
        return;
      }
      previousLayoutKey.current = layoutKey;

      const layoutedElements = getLayoutedElements(newNodes, newEdges);

      // Adjust group node sizes and positions
      setNodes(layoutedElements.nodes);
      setEdges(layoutedElements.edges);
    },
    [topologyData, applicationMap, allIncidents, allAlerts, mutateTopologyData]
  );

  useEffect(
    function watchSelectedApplications() {
      if (selectedApplicationIds.length === 0) {
        setNodes((prev) => prev.map((n) => ({ ...n, hidden: false })));
        setEdges((prev) => prev.map((e) => ({ ...e, hidden: false })));
        return;
      }
      // Get all service nodes that are part of selected applications
      const selectedServiceNodesIds = new Set(
        applications.flatMap((app) =>
          selectedApplicationIds.includes(app.id)
            ? app.services.map((s) => s.id.toString())
            : []
        )
      );
      // Hide all nodes and edges that are not part of selected applications.
      // A hypervisor group stays visible while any of its children is shown,
      // since child positions are relative to it.
      setNodes((prev) => {
        const visibleParents = new Set(
          prev
            .filter((n) => n.parentId && selectedServiceNodesIds.has(n.id))
            .map((n) => n.parentId!)
        );
        return prev.map((n) => {
          const isSelectedService =
            selectedServiceNodesIds.has(n.id) || visibleParents.has(n.id);
          return {
            ...n,
            hidden: n.type === "service" && !isSelectedService,
          };
        });
      });
      setEdges((prev) =>
        prev.map((e) => {
          const isSelectedService =
            selectedServiceNodesIds.has(e.source) &&
            selectedServiceNodesIds.has(e.target);
          return {
            ...e,
            hidden: !isSelectedService,
          };
        })
      );

      const nodesToFit: TopologyNode[] = Array.from(
        selectedServiceNodesIds.values()
      )
        .map((id) => reactFlowInstanceRef.current?.getNode(id))
        .filter((node) => !!node);
      // Then fit view to selected nodes
      reactFlowInstanceRef.current?.fitView({
        padding: 10,
        minZoom: 0.5,
        nodes: nodesToFit,
        duration: 300,
      });
    },
    [applications, selectedApplicationIds, topologyData]
  );

  if (isLoading) {
    return <Loading />;
  }
  if (error) {
    return (
      <div className="mt-20 flex flex-col justify-center">
        <ErrorComponent
          error={error || new Error("Error Loading Topology Data")}
          description="We encountered some problem while trying to load your topology data, please contact us if this issue continues"
          reset={() => {
            mutateTopologyData();
          }}
        />
      </div>
    );
  }

  return (
    <>
      <div className="flex flex-col gap-4 h-full">
        <div className="flex justify-between gap-4 items-center">
          <TopologySearchAutocomplete
            wrapperClassName="w-full flex-1"
            includeApplications={true}
            topologyServices={searchableItems.services}
            applications={searchableItems.applications}
            placeholder="Search for a service or application"
            onSelect={handleSelectFromSearch}
          />
          <TopologyFilters
            value={filters ?? DEFAULT_TOPOLOGY_FILTERS}
            onApply={(nextFilters) => onFiltersChange?.(nextFilters)}
          />

          {/* Using z-index to overflow the manage selection component */}
          <div className="basis-1/3 relative z-30">
            <MultiSelect
              placeholder="Show application"
              value={selectedApplicationIds}
              onValueChange={setSelectedApplicationIds}
              disabled={!applications.length}
            >
              {applications.map((app) => (
                <MultiSelectItem key={app.id} value={app.id}>
                  {app.name}
                </MultiSelectItem>
              ))}
            </MultiSelect>
          </div>
          <div className="flex gap-2">
            <Button
              onClick={() => setIsSidePanelOpen(true)}
              color="orange"
              variant="primary"
              size="md"
              icon={PlusIcon}
            >
              Add Node
            </Button>
            <DropdownMenu.Menu icon={EllipsisHorizontalIcon} label="">
              {menuItems.map((item, index) => (
                <DropdownMenu.Item
                  key={item.label + index}
                  icon={item.icon}
                  label={item.label}
                  onClick={item.onClick}
                />
              ))}
            </DropdownMenu.Menu>
          </div>

          <input
            type="file"
            id="fileInput"
            className="hidden"
            onChange={handleFileUpload}
            accept=".yaml,.json,.csv"
          />

          {!standalone ? (
            <div>
              <Link
                icon={ArrowUpRightIcon}
                iconPosition="right"
                className="mr-2"
                href="/topology"
              >
                Full topology map
              </Link>
            </div>
          ) : null}
        </div>
        <Card className="p-0 h-full mx-auto relative overflow-hidden flex flex-col">
          <ReactFlowProvider>
            <PinnedNodeContext.Provider
              value={pinnedService ? pinnedNodeId : null}
            >
              <ManageSelection
                topologyMutator={mutateTopologyData}
                getServiceById={getServiceById}
              />
              <ReactFlow
                className="topology-v2-map"
                nodes={displayedNodes}
                edges={displayedEdges}
                minZoom={0.1}
                snapToGrid
                fitView
                fitViewOptions={defaultFitViewOptions}
                onNodesChange={onNodesChange}
                onEdgesChange={onEdgesChange}
                onReconnect={onReconnect}
                onReconnectStart={onReconnectStart}
                onReconnectEnd={onReconnectEnd}
                onConnect={onConnect}
                onNodeClick={onNodeClick}
                onEdgeClick={onEdgeClick}
                onPaneClick={closePinnedDetails}
                zoomOnDoubleClick={true}
                nodeTypes={nodeTypes}
                edgeTypes={edgeTypes}
                onInit={(instance) => {
                  reactFlowInstanceRef.current = instance;
                }}
              >
                <Background
                  variant={BackgroundVariant.Dots}
                  gap={20}
                  size={1}
                  color="#cbd5e1"
                />
                <Controls showInteractive={false} />
                <TopologyLegend />
                {pinnedService ? (
                  // Remount per node/edge so the card animates in and resets.
                  <PinnedDetailsPanel key={`node:${pinnedNodeId}`}>
                    <ServiceDetailsCard
                      service={{
                        ...pinnedService,
                        incidents: pinnedNodeData?.incidents,
                        alerts: pinnedNodeData?.alerts,
                      }}
                      onClose={closePinnedDetails}
                    />
                  </PinnedDetailsPanel>
                ) : pinnedEdge ? (
                  <PinnedDetailsPanel key={`edge:${pinnedEdge.id}`}>
                    <ConnectionDetailsCard
                      data={pinnedEdge.data}
                      sourceId={pinnedEdge.source}
                      targetId={pinnedEdge.target}
                      onClose={closePinnedDetails}
                      onSelectNode={pinNode}
                    />
                  </PinnedDetailsPanel>
                ) : null}
              </ReactFlow>
            </PinnedNodeContext.Provider>
          </ReactFlowProvider>
          {!topologyData ||
            (topologyData?.length === 0 && (
              <>
                <div className="absolute top-0 right-0 bg-gray-200 opacity-30 h-full w-full" />
                <div className="absolute top-0 right-0 h-full w-full p-4 md:p-10">
                  <div className="relative w-full h-full flex flex-col justify-center mb-20">
                    <EmptyStateCard
                      className="mb-20 max-w-3xl min-h-72"
                      icon={TbTopologyRing}
                      title="No Topology Yet"
                      description="Start by connecting providers that support topology, import topology data or create a new topology manually"
                    >
                      <div className="flex gap-2">
                        <Button
                          color="orange"
                          variant="secondary"
                          size="md"
                          onClick={handleImportTopology}
                        >
                          Import
                        </Button>
                        <Button
                          color="orange"
                          variant="primary"
                          size="md"
                          onClick={() =>
                            router.push("/providers?labels=topology")
                          }
                        >
                          Connect Providers
                        </Button>
                      </div>
                    </EmptyStateCard>
                  </div>
                </div>
              </>
            ))}
        </Card>
      </div>
      <AddEditNodeSidePanel
        isOpen={isSidePanelOpen}
        topologyMutator={mutateTopologyData}
        handleClose={() => {
          setIsSidePanelOpen(false);
        }}
      />
    </>
  );
}
