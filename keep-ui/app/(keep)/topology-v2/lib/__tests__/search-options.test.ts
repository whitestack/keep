import { getSearchableItems } from "@/app/(keep)/topology-v2/lib/search-options";
import type {
  TopologyApplication,
  TopologyService,
} from "@/app/(keep)/topology-v2/model/models";

// The API returns numeric ids for some endpoints and strings for others.
const service = (id: string | number) =>
  ({ id, service: `svc-${id}` }) as TopologyService;
const application = (id: string, serviceIds: (string | number)[]) =>
  ({
    id,
    name: id,
    services: serviceIds.map(service),
  }) as unknown as TopologyApplication;

const onMap = [service("1"), service("2")];
const appA = application("a", [1]);
const appB = application("b", ["2", "9"]);
const offMap = application("off", ["9"]);

const ids = (selected: string[]) => {
  const result = getSearchableItems(onMap, [appA, appB, offMap], selected);
  return {
    services: result.services.map((s) => s.id),
    applications: result.applications.map((a) => a.id),
  };
};

describe("getSearchableItems", () => {
  it("offers only services and applications present on the map", () => {
    expect(ids([])).toEqual({ services: ["1", "2"], applications: ["a", "b"] });
  });

  it("leaves out what the application selector hides", () => {
    expect(ids(["a"])).toEqual({ services: ["1"], applications: ["a"] });
  });

  it("offers nothing when the selected application is off the map", () => {
    expect(ids(["off"])).toEqual({ services: [], applications: [] });
  });
});
