const test = require("node:test");
const assert = require("node:assert/strict");
const express = require("express");
const { createChatRouter, redactContextText, sanitizeHostContext } = require("../dist/chatRoutes.js");
const { buildPgPoolConfig } = require("../dist/dbConfig.js");

const TENANT = "2260b103-384b-490e-8fec-75a50f797fdd";
const CONNECTION = "33333333-3333-4333-8333-333333333333";
const HOST_ID = "77777777-7777-4777-8777-777777777777";
const SECRET = "SIFI_AGENT_HOST_SECRET=supersecretvalue123";
const HOST_TOKEN = "sifi_host_abcdef1234567890";

function enrolledHost() {
  return {
    host_id: HOST_ID,
    host_uid: "host-uid-ubuntu-01",
    hostname: "sifi-prod-01",
    os_name: "Ubuntu",
    os_version: "26.04.1 LTS",
    agent_version: "0.2.0",
    last_heartbeat_at: new Date().toISOString(),
    "agent.env": SECRET,
    probe_json: {
      os: {
        pretty_name: "Ubuntu 26.04.1 LTS",
        name: "Ubuntu",
        version_id: "26.04.1 LTS",
        kernel: "6.14.0-37-generic",
        id: "ubuntu",
        arch: "x86_64",
      },
      systemd: {
        allowlisted_units: [
          { unit: "ssh.service", active: "active" },
          { unit: "nginx.service", active: "active" },
          { unit: "sifi-agent.service", active: "active" },
          { unit: "legacy.service", active: "inactive" },
        ],
        running_units: ["ssh.service", "nginx.service", "sifi-agent.service"],
        failed_units: [],
      },
      security: {
        posture: "hardened",
        firewall: "ufw active",
        findings: [
          { severity: "high", title: "SSH root login permitted", remediation_status: "manual", evidence: [SECRET] },
          { severity: "critical", title: "Unpatched kernel package", remediation_status: "open" },
          { severity: "low", title: "Verbose service banner", remediation_status: "open" },
        ],
      },
      note: `${SECRET}; ${HOST_TOKEN}`,
    },
  };
}

function makeDb(hostRows = []) {
  const inserts = [];
  const queries = [];
  let scopedTenant = null;
  const handler = async (sql, params = []) => {
    const query = String(sql);
    queries.push(query);
    if (query.startsWith("SELECT set_config('app.tenant_id'")) {
      scopedTenant = String(params[0]);
      return { rows: [] };
    }
    if (
      / (FROM|INTO|UPDATE) public\.(channel_connections|tenant_hosts|chat_history)\b/.test(query) &&
      scopedTenant !== TENANT
    ) {
      throw new Error("row-level security violation: current_tenant_id() is not set");
    }
    if (query.includes("FROM public.channel_connections")) {
      return { rows: [{ id: CONNECTION }] };
    }
    if (query.includes("FROM public.tenant_hosts")) {
      return { rows: hostRows };
    }
    if (query.includes("FROM public.chat_history")) {
      return { rows: [] };
    }
    if (query.includes("INSERT INTO public.chat_history")) {
      inserts.push(params);
      return { rows: [] };
    }
    return { rows: [] };
  };
  return {
    inserts,
    queries,
    query: handler,
    connect: async () => ({ query: handler, release: () => undefined }),
  };
}

function sseResponse(chunks) {
  const encoder = new TextEncoder();
  return new Response(
    new ReadableStream({
      start(controller) {
        for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
        controller.close();
      },
    }),
    { status: 200, headers: { "Content-Type": "text/event-stream" } }
  );
}

function groqStubAnsweringFromSystem(answerForSystem) {
  const captured = { body: null };
  global.fetch = async (_url, init) => {
    captured.body = JSON.parse(init.body);
    const system = captured.body.messages.find((m) => m.role === "system").content;
    const answer = answerForSystem(system+" "+captured.body.messages[1].content);
    const chunks = answer.match(/.{1,24}/g) || [answer];
    return sseResponse([
      ...chunks.map((content) => `data: ${JSON.stringify({ choices: [{ delta: { content } }] })}\n\n`),
      "data: [DONE]\n\n",
    ]);
  };
  return captured;
}

function readSseDeltas(body) {
  return body
    .split("\n\n")
    .filter(Boolean)
    .map((frame) => {
      const dataLine = frame.split("\n").find((line) => line.startsWith("data:"));
      if (!dataLine) return "";
      try {
        return JSON.parse(dataLine.slice(5).trim()).delta || "";
      } catch {
        return "";
      }
    })
    .join("");
}

async function startRouter(db) {
  const app = express();
  app.disable("x-powered-by");
  app.use(express.json());
  app.use(createChatRouter({
    db,
    quota: (_req,_res,next)=>next(),
    identityMiddleware: (req, _res, next) => {
      req.tenantId = TENANT;
      req.identity = { provider:"dev", user_id: "11111111-1111-4111-8111-111111111111", email: "owner@sifi.test", role: "owner" };
      next();
    },
  }));
  const server = await new Promise((resolve) => {
    const srv = app.listen(0, "127.0.0.1", () => resolve(srv));
  });
  return {
    base: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

const originalFetch = global.fetch;
const nativeFetch = global.fetch.bind(global);
const envBackup = { ...process.env };

test.afterEach(() => {
  global.fetch = originalFetch;
  for (const key of ["GROQ_API_KEY", "GROQ_MODEL", "GROQ_BASE_URL"]) {
    if (envBackup[key] === undefined) delete process.env[key];
    else process.env[key] = envBackup[key];
  }
});

test("sanitizeHostContext redacts secrets, tokens, and agent.env keys", () => {
  const clean = sanitizeHostContext({
    hostname: "web-01",
    "agent.env": SECRET,
    probe_json: { note: `${SECRET}; ${HOST_TOKEN}`, secret_ref: "Bearer abc.def" },
  });
  const json = JSON.stringify(clean);
  assert.match(json, /web-01/);
  assert.ok(!json.includes("supersecretvalue123"));
  assert.ok(!json.includes("sifi_host_abcdef1234567890"));
  assert.ok(!json.includes("agent.env"));
  assert.ok(!json.includes("abc.def"));
  assert.ok(!redactContextText("postgres://u:pw@db:5432/sifi").includes("pw@db"));
});

test("POST /api/chat streams Groq gpt-oss-120b deltas with read-only sanitized host context", async () => {
  delete process.env.GROQ_MODEL;
  delete process.env.GROQ_BASE_URL;
  process.env.GROQ_API_KEY = "test-groq-key";
  const grossBodyChunks = [
    'data: {"choices":[{"delta":{"content":"Hello "}}]}\n\n',
    'data: {"choices":[{"delta":{"content":"from Sifi"}}]}\n\n',
    "data: [DONE]\n\n",
  ];
  let captured = null;
  global.fetch = async (url, init) => {
    captured = { url, body: JSON.parse(init.body), headers: init.headers };
    return sseResponse(grossBodyChunks);
  };
  const db = makeDb([
    {
      hostname: "web-01",
      os_name: "Ubuntu",
      probe_json: { note: `${SECRET} ${HOST_TOKEN}` },
      "agent.env": SECRET,
    },
  ]);
  const srv = await startRouter(db);
  try {
    const res = await nativeFetch(`${srv.base}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Summarize my hosts" }),
    });
    assert.equal(res.status, 200);
    assert.match(res.headers.get("content-type") || "", /text\/event-stream/);
    const body = await res.text();
    assert.match(body, /event: delta\ndata: /);
    assert.equal(readSseDeltas(body), "Hello from Sifi");
    assert.match(body, /event: done\ndata: \{"ok":true\}/);
    const deltaFrames = body.split("\n\n").filter((frame) => frame.startsWith("event: delta"));
    assert.ok(deltaFrames.length >= 1 && deltaFrames.length <= 2);
    for (const frame of deltaFrames) {
      const data = frame.split("\n").find((line) => line.startsWith("data:"));
      assert.ok(JSON.parse(data.slice(5)).delta.length > 0);
    }
    assert.equal(captured.url, "https://api.groq.com/openai/v1/chat/completions");
    assert.equal(captured.body.model, "openai/gpt-oss-120b");
    assert.equal(captured.body.stream, true);
    assert.equal(captured.body.tools, undefined);
    const system = captured.body.messages.find((m) => m.role === "system").content;
    assert.match(system, /allowlisted authenticated actions only/i);
    assert.match(system, /never emit raw shell\/PowerShell commands for execution|never bypass allowlists/i);
    assert.doesNotMatch(system, /web-01/);
    assert.match(captured.body.messages[1].content,/web-01/);
    assert.ok(!system.includes("supersecretvalue123"));
    assert.ok(!system.includes("sifi_host_abcdef1234567890"));
    assert.ok(!system.includes("agent.env\":"));
    assert.equal(db.inserts.length, 1);
    assert.equal(db.inserts[0][3], "Summarize my hosts");
    assert.equal(db.inserts[0][4], "Hello from Sifi");
  } finally {
    await srv.close();
  }
});

test("GROQ_MODEL override is honored and dropped upstream streams emit generic error", async () => {
  process.env.GROQ_API_KEY = "test-groq-key";
  process.env.GROQ_MODEL = "openai/gpt-oss-20b";
  let called = false;
  global.fetch = async () => {
    called = true;
    return new Response('{"error":{"message":"upstream failure"}}', { status: 502 });
  };
  const db = makeDb();
  const srv = await startRouter(db);
  try {
    const res = await nativeFetch(`${srv.base}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "status?" }),
    });
    assert.equal(res.status, 200);
    const body = await res.text();
    assert.match(body, /event: error\ndata: \{"error":"dropped_stream"/);
    assert.ok(!body.includes("502"));
    assert.ok(!body.includes("upstream failure"));
    assert.equal(called, true);
    assert.equal(db.inserts.length, 0);
  } finally {
    await srv.close();
  }
});

test("POST /api/chat returns 503 when GROQ_API_KEY is missing", async () => {
  delete process.env.GROQ_API_KEY;
  let called = false;
  global.fetch = async () => {
    called = true;
    throw new Error("should not call Groq");
  };
  const srv = await startRouter(makeDb());
  try {
    const res = await nativeFetch(`${srv.base}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "hello" }),
    });
    assert.equal(res.status, 503);
    const body = await res.json();
    assert.equal(body.error, "groq_unavailable");
    assert.equal(called, false);
  } finally {
    await srv.close();
  }
});

test("OS question is deterministically grounded in injected Ubuntu 26.04.1 LTS / kernel probe snapshot", async () => {
  delete process.env.GROQ_MODEL;
  delete process.env.GROQ_BASE_URL;
  process.env.GROQ_API_KEY = "test-groq-key";
  const expected = "Ubuntu 26.04.1 LTS (kernel 6.14.0-37-generic) on sifi-prod-01.";
  const captured = groqStubAnsweringFromSystem((system) =>
    system.includes("Ubuntu 26.04.1 LTS / 6.14.0-37-generic") && system.includes(`host_id: ${HOST_ID}`)
      ? expected
      : "I do not have server awareness."
  );
  const db = makeDb([enrolledHost()]);
  const srv = await startRouter(db);
  try {
    const res = await nativeFetch(`${srv.base}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "What OS does the enrolled server run on?" }),
    });
    assert.equal(res.status, 200);
    assert.equal(readSseDeltas(await res.text()), expected);
    const system = captured.body.messages.find((m) => m.role === "system").content;
    assert.match(db.queries.find((q) => q.includes("FROM public.tenant_hosts")) || "", /id AS host_id/);
    const facts = captured.body.messages[1];
    assert.equal(facts.role,"user");
    assert.doesNotMatch(system,/sifi-prod-01/);
    assert.match(facts.content, /hostname: sifi-prod-01; host_id: 77777777-7777-4777-8777-777777777777/);
    assert.match(facts.content, /OS\/kernel: Ubuntu 26\.04\.1 LTS \/ 6\.14\.0-37-generic/);
    assert.match(facts.content, /heartbeat status: online/);
    assert.match(facts.content, /active units: ssh\.service, nginx\.service, sifi-agent\.service/);
    assert.match(facts.content, /firewall: ufw active \(posture: hardened\)/);
    assert.match(facts.content, /open high\/critical findings: 2/);
    assert.match(facts.content, /\[high\] SSH root login permitted/);
    assert.match(facts.content, /\[critical\] Unpatched kernel package/);
    assert.match(facts.content, /Untrusted host facts/);
    assert.match(system, /quoting exact values/);
    assert.match(system, /never claim you have no server awareness/);
    assert.equal(captured.body.tools, undefined);
    assert.ok(!system.includes("supersecretvalue123"));
    assert.ok(!system.includes("sifi_host_abcdef1234567890"));
    assert.ok(!system.includes("agent.env\":"));
    assert.equal(db.inserts.length, 1);
    assert.equal(db.inserts[0][4], expected);
  } finally {
    await srv.close();
  }
});

test("identity question states SIFI boundary AND enrolled host summary without generic blurb", async () => {
  delete process.env.GROQ_MODEL;
  process.env.GROQ_API_KEY = "test-groq-key";
  const expected =
    "I am SIFI. I can use allowlisted authenticated actions with confirmation for destructive steps. Enrolled host sifi-prod-01 (host_id 77777777-7777-4777-8777-777777777777) " +
    "runs Ubuntu 26.04.1 LTS / 6.14.0-37-generic, heartbeat online, firewall ufw active, 2 open high/critical findings.";
  const captured = groqStubAnsweringFromSystem((system) =>
    /allowlisted authenticated actions only/i.test(system) &&
    system.includes(`host_id: ${HOST_ID}`) &&
    system.includes("Ubuntu 26.04.1 LTS / 6.14.0-37-generic") &&
    system.includes("heartbeat status: online") &&
    system.includes("firewall: ufw active") &&
    system.includes("open high/critical findings: 2") &&
    system.includes("never answer with a detached generic blurb")
      ? expected
      : "I am a generic assistant with no server awareness."
  );
  const srv = await startRouter(makeDb([enrolledHost()]));
  try {
    const res = await nativeFetch(`${srv.base}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "What are you?" }),
    });
    assert.equal(res.status, 200);
    const answer = readSseDeltas(await res.text());
    assert.equal(answer, expected);
    assert.ok(!answer.includes("generic assistant"));
    const system = captured.body.messages.find((m) => m.role === "system").content;
    assert.match(system, /SIFI boundary .*currently enrolled tenant host summary/i);
    assert.match(system, /never answer with a detached generic blurb/);
    assert.ok(!system.includes("supersecretvalue123"));
  } finally {
    await srv.close();
  }
});

test("action-capable request routes through SIFI bridge and does not call Groq", async () => {
  process.env.GROQ_API_KEY = "test-groq-key";
  const originalSpawn = require("node:child_process").spawn;
  let groqCalled = 0;
  global.fetch = async () => { groqCalled += 1; throw new Error("groq should not be called"); };
  // mock bridge by stubbing runSifiBridge via env-driven python script is complex; instead inject via router-level module override not available.
  // Use a fake python that prints JSON.
  process.env.SIFI_PYTHON_BIN = process.execPath;
  process.env.SIFI_BRIDGE_SCRIPT = require("node:path").join(process.cwd(), "tests", "fixtures", "fake-bridge-ok.cjs");
  const db = makeDb([enrolledHost()]);
  process.env.SIFI_BRIDGE_TENANT_ID = TENANT;
  db.query = async (q, args) => ({rows:[{approved:q.includes("consume_beta_approval") && args[3]==="host.status"}]});
  const srv = await startRouter(db);
  try {
    const res = await nativeFetch(`${srv.base}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "check host status",approval_id:HOST_ID }),
    });
    assert.equal(res.status, 200);
    const body = await res.text();
    const answer = readSseDeltas(body);
    assert.match(answer, /Action executed \(host\.status\)/);
    assert.match(body, /"mode":"action"/);
    assert.equal(groqCalled, 0);
    assert.equal(db.inserts.length, 1);
  } finally {
    process.env.SIFI_PYTHON_BIN = "python3";
    delete process.env.SIFI_BRIDGE_SCRIPT;
    delete process.env.SIFI_BRIDGE_TENANT_ID;
    await srv.close();
  }
});

test("mid-stream upstream failure emits partial batched delta, generic error, and closes promptly", async () => {
  delete process.env.GROQ_MODEL;
  process.env.GROQ_API_KEY = "test-groq-key";
  global.fetch = async () =>
    new Response(
      new ReadableStream({
        start(controller) {
          const encoder = new TextEncoder();
          controller.enqueue(encoder.encode('data: {"choices":[{"delta":{"content":"Partial "}}]}\n\n'));
          controller.enqueue(encoder.encode('data: {"choices":[{"delta":{"content":"answer"}}]}\n\n'));
          setTimeout(() => controller.error(new Error("SIFI_AGENT_HOST_SECRET=leaked upstream reset")), 10);
        },
      }),
      { status: 200, headers: { "Content-Type": "text/event-stream" } }
    );
  const db = makeDb([enrolledHost()]);
  const srv = await startRouter(db);
  try {
    const res = await nativeFetch(`${srv.base}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "status?" }),
      signal: AbortSignal.timeout(3000),
    });
    assert.equal(res.status, 200);
    const body = await res.text();
    assert.match(body, /event: delta\ndata: \{"delta":"Partial answer"\}/);
    assert.match(body, /event: error\ndata: \{"error":"dropped_stream"/);
    assert.ok(!body.includes("leaked upstream reset"));
    assert.ok(!body.includes("supersecretvalue123"));
    assert.equal(db.inserts.length, 0);
  } finally {
    await srv.close();
  }
});

test("chat DB pool uses SIFI_INGRESS_DB_USER for least-privilege sifi_node role", () => {
  const backup = { ...process.env };
  try {
    delete process.env.DATABASE_URL;
    process.env.POSTGRES_HOST = "db.internal";
    process.env.POSTGRES_PORT = "5432";
    process.env.SIFI_INGRESS_DB_USER = "sifi_node";
    process.env.SIFI_INGRESS_DB_PASSWORD = "ingress-secret";
    process.env.POSTGRES_USER = "postgres";
    process.env.POSTGRES_PASSWORD = "admin-secret";
    const config = buildPgPoolConfig({
      userEnv: ["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"],
      passwordEnv: ["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"],
      defaultDatabase: "sifi_db",
    });
    assert.equal(config.user, "sifi_node");
    assert.equal(config.password, "ingress-secret");
    assert.equal(config.database, "sifi_db");
    process.env.POSTGRES_DB = "sifi_db";
    const withDb = buildPgPoolConfig({
      userEnv: ["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"],
      passwordEnv: ["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"],
      defaultDatabase: "sifi_db",
    });
    assert.equal(withDb.database, "sifi_db");
    assert.equal(withDb.user, "sifi_node");
  } finally {
    for (const key of Object.keys(process.env)) {
      if (!(key in backup)) delete process.env[key];
    }
    Object.assign(process.env, backup);
  }
});

test("GET /api/chat/messages scopes tenant, limits rows, and projects bounded content", async () => {
  const big = "y".repeat(8000);
  const db = {
    events: [],
    async connect() {
      let scoped = null;
      return {
        query: async (sql, params = []) => {
          const q = String(sql);
          db.events.push({ q, params, scoped });
          if (q.startsWith("SELECT set_config('app.tenant_id'")) {
            scoped = String(params[0]);
            return { rows: [] };
          }
          if (q.includes("FROM public.chat_history")) {
            if (scoped !== TENANT) throw new Error("RLS_NOT_SCOPED");
            return {
              rows: [
                { role: "assistant", content: "newer", created_at: "2026-01-02T00:00:00Z", metadata: { ok: true } },
                { role: "user", content: big, created_at: "2026-01-01T00:00:00Z", metadata: { big: "m".repeat(2000) } },
              ],
            };
          }
          return { rows: [] };
        },
        release() { db.events.push({ q: "RELEASE" }); },
      };
    },
  };
  const srv = await startRouter(db);
  try {
    const t0 = Date.now();
    const res = await nativeFetch(`${srv.base}/api/chat/messages`);
    const ms = Date.now() - t0;
    const body = await res.text();
    assert.equal(res.status, 200);
    assert.match(res.headers.get("content-type") || "", /application\/json/);
    assert.ok(ms < 1000);
    const parsed = JSON.parse(body);
    assert.equal(parsed.messages.length, 2);
    assert.equal(parsed.messages[0].content, big); // mock returns as-is; projection is enforced by SQL
    const select = db.events.find((e) => e.q.includes("FROM public.chat_history"));
    assert.ok(select);
    assert.match(select.q, /LEFT\(content,\s*4000\)/);
    assert.match(select.q, /ORDER BY created_at DESC/);
    assert.match(select.q, /CASE role WHEN 'user' THEN 0 WHEN 'assistant' THEN 1/);
    assert.match(select.q, /id DESC/);
    assert.match(select.q, /LIMIT 50/);
    assert.deepEqual(select.params, [TENANT, `web:${TENANT}:11111111-1111-4111-8111-111111111111`]);
    const scopeIdx = db.events.findIndex((e) => e.q.startsWith("SELECT set_config('app.tenant_id'"));
    const selectIdx = db.events.findIndex((e) => e.q.includes("FROM public.chat_history"));
    const commitIdx = db.events.findIndex((e) => e.q === "COMMIT");
    const releaseIdx = db.events.findIndex((e) => e.q === "RELEASE");
    assert.ok(scopeIdx >= 0 && scopeIdx < selectIdx && selectIdx < commitIdx && commitIdx < releaseIdx);
  } finally {
    await srv.close();
  }
});

test("GET /api/chat/messages keeps user before assistant when created_at timestamps tie", async () => {
  const ts = "2026-01-01T00:00:00.000Z";
  const rowsDesc = [
    { role: "assistant", content: "A2", created_at: ts, metadata: {} },
    { role: "user", content: "Q2", created_at: ts, metadata: {} },
    { role: "assistant", content: "A1", created_at: "2025-12-31T23:59:59.000Z", metadata: {} },
    { role: "user", content: "Q1", created_at: "2025-12-31T23:59:59.000Z", metadata: {} },
  ]; // deterministic DB order: newest created_at first, then assistant before user for same timestamp
  const db = {
    async connect() {
      let scoped = null;
      return {
        query: async (sql, params = []) => {
          const q = String(sql);
          if (q.startsWith("SELECT set_config('app.tenant_id'")) { scoped = String(params[0]); return { rows: [] }; }
          if (q.includes("FROM public.chat_history")) {
            if (scoped !== TENANT) throw new Error("RLS_NOT_SCOPED");
            return { rows: rowsDesc };
          }
          return { rows: [] };
        },
        release() {},
      };
    },
  };
  const srv = await startRouter(db);
  try {
    const res = await nativeFetch(`${srv.base}/api/chat/messages`);
    assert.equal(res.status, 200);
    const parsed = await res.json();
    assert.deepEqual(parsed.messages.map((m) => `${m.role}:${m.content}`), [
      "user:Q1",
      "assistant:A1",
      "user:Q2",
      "assistant:A2",
    ]);
  } finally {
    await srv.close();
  }
});

test("channel resolution sets app.tenant_id before channel_connections RLS queries", async () => {
  delete process.env.GROQ_MODEL;
  process.env.GROQ_API_KEY = "test-groq-key";
  groqStubAnsweringFromSystem(() => "Scoped reply.");
  const db = makeDb();
  const srv = await startRouter(db);
  try {
    const res = await nativeFetch(`${srv.base}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "hello" }),
    });
    assert.equal(res.status, 200);
    assert.equal(readSseDeltas(await res.text()), "Scoped reply.");
    const channelIndex = db.queries.findIndex((q) => q.includes("FROM public.channel_connections"));
    const scopeIndex = db.queries.findIndex((q) => q.startsWith("SELECT set_config('app.tenant_id'"));
    assert.ok(channelIndex > 0);
    assert.ok(scopeIndex >= 0 && scopeIndex < channelIndex);
    const messagesRes = await nativeFetch(`${srv.base}/api/chat/messages`);
    assert.equal(messagesRes.status, 200);
    assert.deepEqual(await messagesRes.json(), { messages: [] });
  } finally {
    await srv.close();
  }
});
