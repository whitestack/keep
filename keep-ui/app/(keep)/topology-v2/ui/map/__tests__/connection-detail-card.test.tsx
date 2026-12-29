import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { ConnectionDetailsCard } from "@/app/(keep)/topology-v2/ui/map/connection-detail-card";

const data = {
  state: "healthy" as const,
  sourceName: "eth0",
  targetName: "Ethernet1/1",
  sourceStatus: "Unknown",
  targetStatus: "Unknown",
  traffic: {
    interfaceLabel: "Physical interface" as const,
    portName: "eth0",
    receivedBps: 1_250_000,
    transmittedBps: null,
    window: "5m",
    updatedAt: null,
  },
};

describe("ConnectionDetailsCard", () => {
  it("shows the traffic, endpoints and status of the connection", () => {
    render(
      <ConnectionDetailsCard
        data={data}
        sourceId="nic"
        targetId="swp"
        onClose={jest.fn()}
        onSelectNode={jest.fn()}
      />
    );
    expect(screen.getByRole("heading", { name: "eth0" })).toBeInTheDocument();
    expect(
      screen.getByText("Physical interface connection")
    ).toBeInTheDocument();
    expect(screen.getByText("1.25 Mbps")).toBeInTheDocument();
    expect(screen.getByText("No traffic data")).toBeInTheDocument();
    expect(screen.getByText("Average over 5m")).toBeInTheDocument();
    expect(
      screen.getByLabelText("Resource status: Operational")
    ).toBeInTheDocument();
  });

  it("pins an endpoint or closes from the card", () => {
    const onClose = jest.fn();
    const onSelectNode = jest.fn();
    render(
      <ConnectionDetailsCard
        data={data}
        sourceId="nic"
        targetId="swp"
        onClose={onClose}
        onSelectNode={onSelectNode}
      />
    );
    fireEvent.click(screen.getByRole("button", { name: /Ethernet1\/1/ }));
    expect(onSelectNode).toHaveBeenCalledWith("swp");
    fireEvent.click(screen.getByRole("button", { name: "Close details" }));
    expect(onClose).toHaveBeenCalled();
  });
});
