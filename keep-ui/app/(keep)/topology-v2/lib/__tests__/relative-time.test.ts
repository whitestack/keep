import { formatRelativeTime } from "@/app/(keep)/topology-v2/lib/relative-time";

const now = Date.parse("2026-12-10T12:00:00Z");

describe("formatRelativeTime", () => {
  it.each([
    ["2026-12-10T11:59:40Z", "just now"],
    ["2026-12-10T11:55:00Z", "5 minutes ago"],
    ["2026-12-10T10:00:00Z", "2 hours ago"],
    ["2026-12-09T11:00:00Z", "yesterday"],
  ])("formats %s as %s", (value, expected) => {
    expect(formatRelativeTime(value, now)).toBe(expected);
  });

  it("returns undefined for invalid dates", () => {
    expect(formatRelativeTime("not a date", now)).toBeUndefined();
  });
});
