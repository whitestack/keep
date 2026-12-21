import { createContext, useContext } from "react";

/** Id of the node whose details are pinned in the side card, if any. */
export const PinnedNodeContext = createContext<string | null>(null);

export const usePinnedNodeId = () => useContext(PinnedNodeContext);
