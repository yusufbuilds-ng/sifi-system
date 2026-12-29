const test = require("node:test");
const assert = require("node:assert/strict");
const express = require("express");
const {
  applySecurityHeaders,
  installApiNotFound,
  installErrorHandler,
  safeErrorResponse,
} = require("../dist/httpSecurity.js");
const { ALLOWED_EXPIRATION_DAYS, parseCreateTokenInput } = require("../dist/agentTokenPolicy.js");
const { createAgentRouter } = require("../dist/agentRoutes.js");

function startServer(app) {
  return new Promise((resolve) => {
    const server = app.listen(0, "127.0.0.1", () => {
      resolve({
        base: `http://127.0.0.1:${server.address().port}`,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

test("security headers hide framework details and error handler masks stack traces", async () => {
  const app = express();
  app.disable("x-powered-by");
  app.use(applySecurityHeaders);
  app.get("/ok", (_req, res) => res.json({ ok: true }));
  app.get("/boom", () => {
    throw new Error("secret internal path /var/lib/sifi/prod password=postgres://user:pass@db:5432/prod");
  });
  installApiNotFound(app);
  installErrorHandler(app);
  const srv = await startServer(app);
  try {
    const ok = await fetch(`${srv.base}/ok`);
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get("x-powered-by"), null);
    assert.equal(ok.headers.get("x-content-type-options"), "nosniff");
    assert.equal(ok.headers.get("x-frame-options"), "DENY");
    assert.equal(ok.headers.get("referrer-policy"), "strict-origin-when-cross-origin");
    assert.equal(ok.headers.get("server"), "Sifi");
    assert.match(ok.headers.get("x-request-id") || "", /^[a-f0-9]{16}$/);

    const missing = await fetch(`${srv.base}/api/does-not-exist`);
    assert.equal(missing.status, 404);
    assert.equal(missing.headers.get("content-type"), "application/json; charset=utf-8");
    const missingBody = await missing.json();
    assert.equal(missingBody.error, "not_found");
    assert.ok(!JSON.stringify(missingBody).includes("Express"));

    const boom = await fetch(`${srv.base}/boom`);
    assert.equal(boom.status, 500);
    const body = await boom.json();
    assert.equal(body.ok, false);
    assert.equal(body.error, "internal_error");
    assert.match(body.request_id, /^[a-f0-9]{16}$/);
    assert.equal(body.request_id, boom.headers.get("x-request-id"));
    assert.ok(!JSON.stringify(body).includes("/var/lib/sifi"));
    assert.ok(!JSON.stringify(body).includes("postgres://"));
    assert.ok(!JSON.stringify(body).includes("password="));
    assert.ok(!JSON.stringify(body).includes("at Object"));
  } finally {
    await srv.close();
  }
});

test("safeErrorResponse keeps 5xx bodies opaque and correlates via request_id", async () => {
  const app = express();
  app.use(applySecurityHeaders);
  app.get("/fail", (_req, res) => safeErrorResponse(res, 503, "service_unavailable", new Error("PG 42P01 relation public.users")));
  const srv = await startServer(app);
  try {
    const res = await fetch(`${srv.base}/fail`);
    assert.equal(res.status, 503);
    const body = await res.json();
    assert.equal(body.error, "service_unavailable");
    assert.match(body.request_id, /^[a-f0-9]{16}$/);
    assert.ok(!JSON.stringify(body).includes("42P01"));
    assert.ok(!JSON.stringify(body).includes("public.users"));
  } finally {
    await srv.close();
  }
});

test("enrollment token expiration accepts only 30/60/90/Never and computes expires_at server-side", () => {
  assert.deepEqual([...ALLOWED_EXPIRATION_DAYS], [30, 60, 90]);
  const now = Date.now();
  for (const days of ALLOWED_EXPIRATION_DAYS) {
    for (const body of [{ validity: String(days) }, { expires_in_days: days }, { validity: String(days), expires_in_days: 1 }]) {
      const parsed = parseCreateTokenInput(body);
      assert.ok("expiresAt" in parsed, JSON.stringify(body));
      const delta = new Date(parsed.expiresAt).getTime() - now;
      assert.ok(Math.abs(delta - days * 86_400_000) < 5000, `${JSON.stringify(body)} delta=${delta}`);
    }
  }
  for (const body of [{ validity: "never" }, { expires_in_days: undefined }, {}]) {
    const parsed = parseCreateTokenInput(body);
    assert.deepEqual(parsed, { name: "Enrollment token", expiresAt: null });
  }
  for (const body of [
    { expires_in_days: 1 },
    { expires_in_days: 7 },
    { expires_in_days: 365 },
    { expires_in_days: 3650 },
    { expires_in_days: 0 },
    { expires_in_days: -30 },
    { expires_in_days: 30.5 },
    { expires_in_days: "30 days" },
    { validity: "365" },
    { validity: "always" },
    { expires_at: new Date(now + 30 * 86_400_000).toISOString() },
  ]) {
    assert.deepEqual(parseCreateTokenInput(body), { error: "invalid_expires_in_days" }, JSON.stringify(body));
  }
});

test("agent router database errors never leak SQLSTATE, schema names, or stack traces", async () => {
  const app = express();
  app.disable("x-powered-by");
  app.use(express.json());
  app.use(applySecurityHeaders);
  const router = createAgentRouter({
    pool: {
      query: async () => {
        throw Object.assign(new Error('relation "public.tenant_users" does not exist'), { code: "42P01" });
      },
      connect: async () => ({
        query: async () => {
          throw Object.assign(new Error('permission denied for table tenant_hosts'), { code: "42501" });
        },
        release: () => undefined,
      }),
    },
    identityMiddleware: (req, _res, next) => {
      req.tenantId = "2260b103-384b-490e-8fec-75a50f797fdd";
      req.identity = { provider: "dev", user_id: "11111111-1111-4111-8111-111111111111", email: "owner@sifi.test", role: "owner" };
      next();
    },
  });
  app.use(router);
  installErrorHandler(app);
  const srv = await startServer(app);
  try {
    const res = await fetch(`${srv.base}/api/agent/enrollment-tokens`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Leak probe", validity: "30" }),
    });
    assert.equal(res.status, 500);
    const body = await res.json();
    assert.equal(body.error, "internal_error");
    assert.match(body.request_id, /^[a-f0-9]{16}$/);
    const text = JSON.stringify(body);
    assert.ok(!text.includes("42P01"));
    assert.ok(!text.includes("42501"));
    assert.ok(!text.includes("tenant_hosts"));
    assert.ok(!text.includes("permission denied"));
    assert.ok(!text.includes("at async"));
  } finally {
    await srv.close();
  }
});
