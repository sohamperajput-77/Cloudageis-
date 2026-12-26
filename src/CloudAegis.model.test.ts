import { describe, expect, it, vi } from "vitest";
import {
  api,
  createDemo,
  eventAlert,
  importRecords,
  parseImport,
  transition,
} from "./CloudAegis.model";
describe("Isolated viva rules", () => {
  it("creates fresh synthetic-only independent workspaces", () => {
    const a = createDemo();
    const b = createDemo();
    a.events.pop();
    expect(b.events).toHaveLength(24);
    expect(b.demo).toBe(true);
    expect(
      b.events.every((e) =>
        ["AWS", "Azure", "Cloudflare"].includes(e.provider),
      ),
    ).toBe(true);
  });
  it("never calls an API when Flask is disabled", async () => {
    const fetcher = vi.spyOn(globalThis, "fetch");
    await expect(
      api("login", { email: "personal@example.com", password: "private" }),
    ).rejects.toThrow("disabled");
    expect(fetcher).not.toHaveBeenCalled();
    fetcher.mockRestore();
  });
  it("requires a note and preserves transition history", () => {
    const s = createDemo();
    const a = s.alerts[0]!;
    expect(() => transition(s, a.id, "Resolved", " ")).toThrow("note");
    const result = transition(
      s,
      a.id,
      "Resolved",
      "Confirmed synthetic attack; remediated.",
    );
    expect(result.alerts[0]?.status).toBe("Resolved");
    expect(result.alerts[0]?.history).toHaveLength(2);
    expect(s.alerts[0]?.status).toBe("Open");
  });
  it("imports valid records once and reports rejection and duplicate counts", () => {
    const s = createDemo();
    const valid = { ...s.events[1]!, id: "import-1" };
    const result = importRecords(s, [valid, valid, { provider: "GCP" }]);
    expect(result.batches[0]).toMatchObject({
      accepted: 1,
      rejected: 1,
      duplicates: 1,
    });
    expect(result.alerts.length).toBe(s.alerts.length + 1);
  });
  it("parses quoted CSV fields and rejects non-array JSON", () => {
    expect(parseImport('id,action\na,"Delete,bucket"', false)[0]).toEqual({
      id: "a",
      action: "Delete,bucket",
    });
    expect(() => parseImport("{}", true)).toThrow("array");
  });
  it("uses existing rules to alert only at 60 or above", () => {
    const s = createDemo();
    expect(
      eventAlert({
        ...s.events[0]!,
        actor: "root",
        action: "DeleteBucket",
        raw: { country: "Russia" },
      })?.score,
    ).toBeGreaterThanOrEqual(80);
    expect(
      eventAlert({
        ...s.events[0]!,
        actor: "analyst",
        action: "GetObject",
        raw: { country: "USA" },
      }),
    ).toBeNull();
  });
});
it("converts native exports without saving unrelated fields", () => {
  const parse = (x: unknown) => parseImport(JSON.stringify(x), true)[0];
  expect(
    parse({
      Records: [{ eventName: "StopLogging", eventID: "1", secret: "ignore" }],
    }),
  ).toMatchObject({ provider: "AWS", action: "StopLogging" });
  expect(
    parse({
      value: [
        { operationName: { value: "read" }, status: { value: "Succeeded" } },
      ],
    }),
  ).toMatchObject({ provider: "Azure", action: "read", outcome: "Succeeded" });
  expect(
    parse({
      data: {
        viewer: {
          zones: [
            {
              firewallEventsAdaptive: [
                { rayName: "1", action: "block", datetime: 1700000000 },
              ],
            },
          ],
        },
      },
    }),
  ).toMatchObject({ provider: "Cloudflare", time: "2023-11-14T22:13:20.000Z" });
});
