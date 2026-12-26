const test = require("node:test");
const assert = require("node:assert/strict");
const express = require("express");
const { createChatRouter, redactContextText, sanitizeHostContext } = require("../dist/chatRoutes.js");

const TENANT = "2260b103-384b-490e-8fec-75a50f797fdd";
const CONNECTION = "33333333-3333-4333-8333-333333333333";
const SECRET = "SIFI_AGENT_HOST_SECRET=supersecretvalue123";
const HOST_TOKEN = "sifi_host_abcdef1234567890";

function makeDb(hostRows = []) {
  const inserts = [];
  const handler = async (sql, params = []) => {
    const query = String(sql);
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

async function startRouter(db) {
  const app = express();
  app.disable("x-powered-by");
  app.use(express.json());
  app.use(createChatRouter({
    db,
    identityMiddleware: (req, _res, next) => {
      req.tenantId = TENANT;
      req.identity = { user_id: "11111111-1111-4111-8111-111111111111", email: "owner@sifi.test", role: "owner" };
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
    assert.match(body, /event: delta\ndata: \{"delta":"Hello "\}/);
    assert.match(body, /event: delta\ndata: \{"delta":"from Sifi"\}/);
    assert.match(body, /event: done\ndata: \{"ok":true\}/);
    assert.equal(captured.url, "https://api.groq.com/openai/v1/chat/completions");
    assert.equal(captured.body.model, "openai/gpt-oss-120b");
    assert.equal(captured.body.stream, true);
    assert.equal(captured.body.tools, undefined);
    const system = captured.body.messages.find((m) => m.role === "system").content;
    assert.match(system, /read-only advisory/i);
    assert.match(system, /never emit tool calls or remote shell commands/i);
    assert.match(system, /web-01/);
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
