const { test } = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const { createAuditLog } = require("../dist/auditLog.js");

function response() {
  const res = new EventEmitter();
  res.locals = {};
  res.statusCode = 403;
  res.writableFinished = true;
  return res;
}

test("unauthenticated source denial records nullable identity fields", async () => {
  const queries = [];
  const db = { query: async (sql, values) => { queries.push({sql, values}); return {rows: []}; } };
  const middleware = createAuditLog(db);
  const req = { originalUrl: "/api/auth/login", socket: {} };
  const res = response();
  res.locals.sourceDenied = true;
  middleware(req, res, () => undefined);
  res.emit("finish");
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(queries.length, 1);
  assert.deepEqual(queries[0].values, [null, null, "source_denied", 403]);
});

test("audit write failures expose the redacted database error", async () => {
  const errors = [];
  const original = console.error;
  console.error = (...args) => errors.push(args);
  try {
    const db = { query: async () => { throw new Error("permission denied for table security_events password=hidden-value"); } };
    const middleware = createAuditLog(db);
    const req = { originalUrl: "/api/auth/login", socket: {} };
    const res = response();
    res.locals.sourceDenied = true;
    middleware(req, res, () => undefined);
    res.emit("finish");
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(errors[0][0], "security_event_write_failed");
    assert.match(String(errors[0][3]), /permission denied/);
    assert.doesNotMatch(String(errors[0][3]), /hidden-value/);
  } finally {
    console.error = original;
  }
});
