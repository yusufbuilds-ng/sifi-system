const { test } = require("node:test");
const assert = require("node:assert/strict");
const { isMissingHostWatchSchema } = require("../dist/monitor.js");

test("monitor classifies missing host-watch migrations", () => {
  assert.equal(isMissingHostWatchSchema(new Error('function public.evaluate_host_watch() does not exist')), true);
  assert.equal(isMissingHostWatchSchema(new Error('relation "host_watch" does not exist')), true);
  assert.equal(isMissingHostWatchSchema(new Error("connection refused")), false);
});
