const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const express = require("express");
const { createAgentRouter } = require("../dist/agentRoutes.js");
const { generateEnrollmentToken } = require("../dist/agentTokenPolicy.js");

const TENANT = "2260b103-384b-490e-8fec-75a50f797fdd";
const OWNER = { user_id: "11111111-1111-4111-8111-111111111111", email: "owner@sifi.test", role: "owner" };
const MEMBER_A = { user_id: "22222222-2222-4222-8222-222222222222", email: "alice@sifi.test", role: "member" };
const MEMBER_B = { user_id: "33333333-3333-4333-8333-333333333333", email: "bob@sifi.test", role: "member" };
const USERS = [OWNER, MEMBER_A, MEMBER_B];

function sha256(v) {
  return crypto.createHash("sha256").update(v).digest("hex");
}

function createStore() {
  return {
    tokens: [],
    legacyTenantTokens: [],
    hosts: [],
    audit: [],
    plan: "pro",
    users: USERS,
  };
}

function enrich(store, row) {
  const user = store.users.find((u) => u.user_id === row.created_by_user_id);
  return { ...row, created_by_email: user ? user.email : null };
}

function makeDb(store) {
  function query(sql, values = []) {
    const s = sql.replace(/\s+/g, " ").trim();
    if (/^(BEGIN|COMMIT|ROLLBACK)$/.test(s) || s.startsWith("SELECT set_config(")) {
      return Promise.resolve({ rows: [], rowCount: 0 });
    }
    if (s.includes("FROM public.agent_enrollment_tokens t") && s.includes("LEFT JOIN public.tenant_users")) {
      let rows = s.includes("WHERE t.id =")
        ? store.tokens.filter((t) => t.id === values[0] && t.tenant_id === values[1])
        : store.tokens.filter((t) => t.tenant_id === values[0]);
      rows = rows.map((t) => enrich(store, t));
      rows.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
      return Promise.resolve({ rows, rowCount: rows.length });
    }
    if (s.includes("INSERT INTO public.agent_enrollment_tokens")) {
      const [tenant_id, name, token_prefix, token_hash, created_by_user_id, created_by, expires_at] = values;
      const row = {
        id: crypto.randomUUID(),
        tenant_id,
        name,
        token_prefix,
        token_hash,
        created_by_user_id: created_by_user_id || null,
        created_by: created_by || null,
        created_at: new Date().toISOString(),
        last_used_at: null,
        expires_at: expires_at || null,
        revoked_at: null,
        enrollment_count: 0,
        used_at: null,
        reusable: s.includes("VALUES ($1::uuid, $2, $3, $4, $5::uuid, $6, $7, true)"),
      };
      store.tokens.push(row);
      return Promise.resolve({ rows: [row], rowCount: 1 });
    }
    if (s.includes("UPDATE public.agent_enrollment_tokens SET name")) {
      const row = store.tokens.find((t) => t.id === values[0] && t.tenant_id === values[1]);
      if (row) row.name = values[2];
      return Promise.resolve({ rows: row ? [row] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("UPDATE public.agent_enrollment_tokens SET revoked_at")) {
      const row = store.tokens.find((t) => t.id === values[0] && t.tenant_id === values[1]);
      if (row && !row.revoked_at) row.revoked_at = new Date().toISOString();
      return Promise.resolve({ rows: row ? [row] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("UPDATE public.agent_enrollment_tokens SET last_used_at = now(), enrollment_count")) {
      const row = store.tokens.find((t) => t.id === values[0] && t.tenant_id === values[1]);
      if (row) {
        row.last_used_at = new Date().toISOString();
        row.enrollment_count += 1;
      }
      return Promise.resolve({ rows: [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("UPDATE public.agent_enrollment_tokens SET used_by_host_id")) {
      const row = store.tokens.find((t) => t.id === values[0]);
      if (row) {
        row.used_at = new Date().toISOString();
        row.used_by_host_id = values[1];
        row.last_used_at = row.used_at;
      }
      return Promise.resolve({ rows: [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("INSERT INTO public.audit_logs")) {
      const action = s.match(/'agent_enrollment_token_[a-z]+'/)?.[0]?.replaceAll("'", "");
      const entry = {
        tenant_id: values[0],
        actor_id: values[1],
        action,
        resource_type: "agent_enrollment_token",
        resource_id: values[2],
        payload: JSON.parse(values[3]),
      };
      store.audit.push(entry);
      return Promise.resolve({ rows: [], rowCount: 1 });
    }
    if (s.includes("SELECT plan FROM public.tenants")) {
      return Promise.resolve({ rows: [{ plan: store.plan }], rowCount: 1 });
    }
    if (s.includes("SELECT count(*)::text AS n FROM public.tenant_hosts")) {
      const n = store.hosts.filter((h) => h.tenant_id === values[0] && !h.revoked_at).length;
      return Promise.resolve({ rows: [{ n: String(n) }], rowCount: 1 });
    }
    if (s.includes("SELECT token_id, tenant_id, reusable FROM public.resolve_agent_enrollment_token")) {
      const row = store.tokens.find((t) => t.token_hash === values[0] && !t.revoked_at && t.reusable && (!t.expires_at || new Date(t.expires_at) > new Date()));
      return Promise.resolve({ rows: row ? [{ token_id: row.id, tenant_id: row.tenant_id, reusable: row.reusable }] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("SELECT id, tenant_id, token_hash FROM public.tenant_auth_tokens")) {
      const row = store.legacyTenantTokens.find((t) => t.token_hash === values[0] && !t.revoked_at && (!t.expires_at || new Date(t.expires_at) > new Date()));
      return Promise.resolve({ rows: row ? [row] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("UPDATE public.tenant_auth_tokens SET last_used_at")) {
      const row = store.legacyTenantTokens.find((t) => t.tenant_id === values[0] && t.token_hash === values[1]);
      if (row) row.last_used_at = new Date().toISOString();
      return Promise.resolve({ rows: [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("SELECT token_id, tenant_id FROM public.consume_agent_enrollment_token")) {
      const row = store.tokens.find((t) => t.token_hash === values[0] && !t.used_at && !t.revoked_at && (!t.expires_at || new Date(t.expires_at) > new Date()));
      if (row) {
        row.used_at = new Date().toISOString();
        row.last_used_at = row.used_at;
      }
      return Promise.resolve({ rows: row ? [{ token_id: row.id, tenant_id: row.tenant_id }] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("SELECT id, revoked_at FROM public.tenant_hosts")) {
      const row = store.hosts.find((h) => h.tenant_id === values[0] && h.host_uid === values[1]);
      return Promise.resolve({ rows: row ? [{ id: row.id, revoked_at: row.revoked_at }] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("INSERT INTO public.tenant_hosts")) {
      const row = {
        id: crypto.randomUUID(),
        tenant_id: values[0],
        host_uid: values[1],
        hostname: values[2],
        os_name: values[3],
        os_version: values[4],
        agent_version: values[5],
        host_secret_hash: values[6],
        probe_json: JSON.parse(values[7]),
        last_probe_at: new Date().toISOString(),
        last_heartbeat_at: new Date().toISOString(),
        revoked_at: null,
      };
      store.hosts.push(row);
      return Promise.resolve({ rows: [{ id: row.id }], rowCount: 1 });
    }
    if (s.includes("UPDATE public.tenant_hosts") && s.includes("host_secret_hash")) {
      const row = store.hosts.find((h) => h.id === values[0] && h.tenant_id === values[1]);
      if (row) {
        Object.assign(row, {
          hostname: values[2], os_name: values[3], os_version: values[4],
          agent_version: values[5], host_secret_hash: values[6],
          probe_json: JSON.parse(values[7]), last_probe_at: new Date().toISOString(),
          last_heartbeat_at: new Date().toISOString(), revoked_at: null,
        });
      }
      return Promise.resolve({ rows: row ? [{ id: row.id }] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("SELECT id, host_uid, hostname") ) {
      return Promise.resolve({ rows: store.hosts.map((h) => ({ ...h, host_secret_hash: undefined })), rowCount: store.hosts.length });
    }
    if (s.includes("SELECT host_id, tenant_id, host_uid FROM public.resolve_tenant_host_by_secret")) {
      const row = store.hosts.find((h) => h.host_secret_hash === values[0] && !h.revoked_at);
      return Promise.resolve({ rows: row ? [{ host_id: row.id, tenant_id: row.tenant_id, host_uid: row.host_uid }] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("UPDATE public.tenant_hosts") && s.includes("last_probe_at = now()")) {
      const row = store.hosts.find((h) => h.id === values[0] && h.tenant_id === values[6] && !h.revoked_at);
      if (row) {
        row.probe_json = JSON.parse(values[1]);
        row.last_probe_at = new Date().toISOString();
        row.last_heartbeat_at = new Date().toISOString();
      }
      return Promise.resolve({ rows: row ? [{ id: row.id }] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("UPDATE public.tenant_hosts") && s.includes("last_heartbeat_at = now()")) {
      const row = store.hosts.find((h) => h.id === values[0] && h.tenant_id === values[3] && !h.revoked_at);
      if (row) row.last_heartbeat_at = new Date().toISOString();
      return Promise.resolve({ rows: row ? [{ id: row.id }] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("FROM public.agent_enrollment_tokens") && s.includes("WHERE tenant_id = $1::uuid AND revoked_at IS NULL")) {
      const rows = store.tokens.filter((t) => t.tenant_id === values[0] && !t.revoked_at && (!t.expires_at || new Date(t.expires_at) > new Date()));
      return Promise.resolve({ rows, rowCount: rows.length });
    }
    throw new Error(`unexpected sql: ${s.slice(0, 180)}`);
  }
  return {
    query,
    async connect() {
      return { query, release() {} };
    },
  };
}

async function startServer(store, actor = OWNER) {
  const app = express();
  app.use(express.json({ limit: "256kb" }));
  app.use((req, _res, next) => {
    req.tenantId = TENANT;
    req.identity = actor;
    next();
  });
  app.use(createAgentRouter({ pool: makeDb(store), identityMiddleware: (_req, _res, next) => next() }));
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    base,
    async close() {
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

async function req(base, path, { method = "GET", body, bearer } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (bearer) headers.Authorization = `Bearer ${bearer}`;
  const resp = await fetch(`${base}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: resp.status, body: await resp.json().catch(() => ({})) };
}

test("create/list multi-key enrollment tokens stores only hash and prefix", async () => {
  const store = createStore();
  const srv = await startServer(store, OWNER);
  try {
    const created = await req(srv.base, "/api/agent/enrollment-tokens", {
      method: "POST",
      body: { name: "Production web-01", expires_in_days: 30 },
    });
    assert.equal(created.status, 201);
    assert.match(created.body.token, /^sifi_tok_[A-Za-z0-9_-]{43}$/);
    assert.match(created.body.enroll_command, /^sudo sifi-aws-agent enroll --server <NODE_BFF_ORIGIN> --token sifi_tok_/);
    assert.equal(created.body.enrollment_token.name, "Production web-01");
    assert.equal(created.body.enrollment_token.status, "active");
    assert.equal(store.tokens.length, 1);
    assert.equal(store.tokens[0].token_hash, sha256(created.body.token));
    assert.equal(store.tokens[0].token_prefix, created.body.token.slice(0, 13));
    assert.ok(!JSON.stringify(store.tokens).includes(created.body.token));
    assert.ok(created.body.enrollment_token.expires_at);

    const listed = await req(srv.base, "/api/agent/enrollment-tokens");
    assert.equal(listed.status, 200);
    assert.equal(listed.body.tokens.length, 1);
    assert.equal(listed.body.tokens[0].token_masked, `${created.body.token.slice(0, 13)}••••••••`);
    assert.equal(listed.body.tokens[0].enrollment_count, 0);
    assert.equal(listed.body.can_manage_all, true);
    assert.equal(store.audit.length, 1);
    assert.equal(store.audit[0].action, "agent_enrollment_token_created");
    assert.ok(!JSON.stringify(store.audit).includes(created.body.token));
  } finally {
    await srv.close();
  }
});

test("creator-scoped list/rename/revoke returns 403 on cross-user revoke", async () => {
  const store = createStore();
  const srv = await startServer(store, MEMBER_A);
  try {
    const created = await req(srv.base, "/api/agent/enrollment-tokens", { method: "POST", body: { name: "Alice key" } });
    const id = created.body.enrollment_token.id;
    const other = await startServer(store, MEMBER_B);
    try {
      const listedB = await req(other.base, "/api/agent/enrollment-tokens");
      assert.equal(listedB.body.tokens.length, 0);
      const revokeB = await req(other.base, `/api/agent/enrollment-tokens/${id}/revoke`, { method: "POST" });
      assert.equal(revokeB.status, 403);
      const renameB = await req(other.base, `/api/agent/enrollment-tokens/${id}`, { method: "PATCH", body: { name: "hijack" } });
      assert.equal(renameB.status, 403);
    } finally {
      await other.close();
    }
    const renamed = await req(srv.base, `/api/agent/enrollment-tokens/${id}`, { method: "PATCH", body: { name: "Alice prod" } });
    assert.equal(renamed.status, 200);
    assert.equal(renamed.body.enrollment_token.name, "Alice prod");

    const admin = await startServer(store, OWNER);
    try {
      const revoke = await req(admin.base, `/api/agent/enrollment-tokens/${id}/revoke`, { method: "POST" });
      assert.equal(revoke.status, 200);
      assert.equal(revoke.body.enrollment_token.status, "revoked");
    } finally {
      await admin.close();
    }
    assert.deepEqual(store.audit.map((a) => a.action), [
      "agent_enrollment_token_created",
      "agent_enrollment_token_renamed",
      "agent_enrollment_token_revoked",
    ]);
  } finally {
    await srv.close();
  }
});

test("enrollment token exchange issues per-host lease; revocation does not disconnect host", async () => {
  const store = createStore();
  const srv = await startServer(store, OWNER);
  try {
    const created = await req(srv.base, "/api/agent/enrollment-tokens", { method: "POST", body: { name: "Host key" } });
    const tokenId = created.body.enrollment_token.id;
    const enrollBody = {
      enrollment_token: created.body.token,
      host_uid: "machine-123",
      hostname: "web-01",
      os_name: "Ubuntu",
      os_version: "24.04",
      agent_version: "0.1.0",
      probe_json: { os: { id: "ubuntu", version_id: "24.04" }, systemd: { running_units: ["ssh.service"] } },
    };
    const enrolled = await req(srv.base, "/api/agent/enroll", { method: "POST", body: enrollBody });
    assert.equal(enrolled.status, 201);
    assert.match(enrolled.body.host_secret, /^sifi_host_[A-Za-z0-9_-]{43}$/);
    assert.equal(enrolled.body.credential_path_hint, "/etc/sifi-agent/agent.env");
    assert.equal(enrolled.body.probe_path_hint, "/var/lib/sifi-agent/probe.json");
    assert.equal(store.tokens[0].enrollment_count, 1);
    assert.ok(store.tokens[0].last_used_at);

    const revoked = await req(srv.base, `/api/agent/enrollment-tokens/${tokenId}/revoke`, { method: "POST" });
    assert.equal(revoked.status, 200);
    const reEnroll = await req(srv.base, "/api/agent/enroll", { method: "POST", body: enrollBody });
    assert.equal(reEnroll.status, 401);

    const hb = await req(srv.base, "/api/agent/heartbeat", {
      method: "POST",
      bearer: enrolled.body.host_secret,
      body: { agent_version: "0.1.0", hostname: "web-01" },
    });
    assert.equal(hb.status, 200);
    const probe = await req(srv.base, "/api/agent/probe", {
      method: "POST",
      bearer: enrolled.body.host_secret,
      body: { probe_json: { os: { id: "ubuntu", version_id: "24.04" }, docker: { socket_present: false } } },
    });
    assert.equal(probe.status, 200);
    assert.equal(store.hosts[0].probe_json.docker.socket_present, false);
  } finally {
    await srv.close();
  }
});

test("legacy single-token and one-time enrollment tokens remain supported", async () => {
  const store = createStore();
  const srv = await startServer(store, OWNER);
  try {
    const legacy = generateEnrollmentToken();
    store.legacyTenantTokens.push({
      id: crypto.randomUUID(),
      tenant_id: TENANT,
      token_hash: legacy.hash,
      revoked_at: null,
      expires_at: null,
      last_used_at: null,
    });
    const oneTimeRaw = `sifi_enroll_${crypto.randomBytes(24).toString("base64url")}`;
    store.tokens.push({
      id: crypto.randomUUID(),
      tenant_id: TENANT,
      name: "Legacy",
      token_prefix: "",
      token_hash: sha256(oneTimeRaw),
      created_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 3600_000).toISOString(),
      revoked_at: null,
      last_used_at: null,
      enrollment_count: 0,
      used_at: null,
      reusable: false,
    });

    const first = await req(srv.base, "/api/agent/enroll", {
      method: "POST",
      body: { enrollment_token: legacy.raw, host_uid: "legacy-host", hostname: "legacy-01" },
    });
    assert.equal(first.status, 201);
    assert.equal(store.legacyTenantTokens[0].last_used_at !== null, true);

    const second = await req(srv.base, "/api/agent/enroll", {
      method: "POST",
      body: { enrollment_token: oneTimeRaw, host_uid: "onetime-host", hostname: "onetime-01" },
    });
    assert.equal(second.status, 201);
    const replay = await req(srv.base, "/api/agent/enroll", {
      method: "POST",
      body: { enrollment_token: oneTimeRaw, host_uid: "onetime-host-2", hostname: "onetime-02" },
    });
    assert.equal(replay.status, 401);
  } finally {
    await srv.close();
  }
});
