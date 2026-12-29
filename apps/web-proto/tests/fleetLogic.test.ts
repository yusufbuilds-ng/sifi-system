import { test } from "node:test";
import assert from "node:assert/strict";
import { hostArchiveKey, hostCheckFallback, hostLifecycle, visibleFleetHosts } from "../src/fleetLogic";

const now = Date.parse("2026-12-29T12:00:00.000Z");

test("unreachable hosts become stale/decommissioned after a day, while recent silence is an active outage", () => {
  const stale = hostLifecycle({
    hostname: "retired-edge",
    status: "unreachable",
    last: "2026-12-27T10:00:00.000Z",
    checked: null,
    sampled: null,
  }, now);
  assert.equal(stale.key, "stale");
  assert.match(stale.label, /decommissioned/);
  assert.match(stale.detail, /Last seen/);

  const outage = hostLifecycle({
    hostname: "edge-1",
    status: "unreachable",
    last: "2026-12-29T09:00:00.000Z",
    checked: null,
    sampled: null,
  }, now);
  assert.equal(outage.key, "outage");
  assert.equal(outage.label, "Active outage");
});

test("host probe fallback surfaces latest checks when tool activity is empty", () => {
  const checks = hostCheckFallback([
    { hostname: "older", status: "online", last: "2026-12-29T08:00:00.000Z", checked: null, sampled: "2026-12-29T08:30:00.000Z" },
    { hostname: "newer", status: "late", last: "2026-12-29T11:00:00.000Z", checked: "2026-12-29T11:50:00.000Z", sampled: null },
    { hostname: "never-seen", status: "unknown", last: null, checked: null, sampled: null },
  ], now);
  assert.equal(checks.length, 2);
  assert.equal(checks[0].tool_name, "newer host probe");
  assert.equal(checks[0].status, "late");
  assert.match(checks[1].detail, /Online/);
});

test("archived hosts stay auditable behind the Archived / Stale filter", () => {
  const active = { hostname: "edge-1", status: "online", last: "2026-12-29T11:59:00.000Z", checked: null, sampled: null };
  const stale = { hostname: "retired-edge", status: "unreachable", last: "2026-12-27T10:00:00.000Z", checked: null, sampled: null };
  const archived = new Set([hostArchiveKey(stale)]);
  assert.deepEqual(visibleFleetHosts([active, stale], archived, false).map((host) => host.hostname), ["edge-1"]);
  assert.deepEqual(visibleFleetHosts([active, stale], archived, true).map((host) => host.hostname), ["retired-edge"]);
});
