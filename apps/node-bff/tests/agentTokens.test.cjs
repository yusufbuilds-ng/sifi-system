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
    serviceStates: [],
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
  function tokenForHost(host) {
    return host.enrollment_key_id
      ? store.tokens.find((t) => t.id === host.enrollment_key_id)
      : undefined;
  }
  function keyActive(token) {
    return Boolean(token && !token.revoked_at && (!token.expires_at || new Date(token.expires_at) > new Date()));
  }
  function revokeHostsForToken(tokenId, reason) {
    const ids = [];
    for (const h of store.hosts) {
      if (h.enrollment_key_id === tokenId && !h.revoked_at) {
        h.revoked_at = new Date().toISOString();
        h.revocation_reason = reason;
        ids.push(h.id);
      }
    }
    return ids;
  }
  function query(sql, values = []) {
    const s = sql.replace(/\s+/g, " ").trim();
    if (/^(BEGIN|COMMIT|ROLLBACK)$/.test(s) || s.startsWith("SELECT set_config(")) {
      return Promise.resolve({ rows: [], rowCount: 0 });
    }
    if (s.includes("SELECT host_id FROM public.expire_hosts_for_enrollment_keys()")) {
      const ids = [];
      for (const t of store.tokens) {
        if (t.expires_at && new Date(t.expires_at) <= new Date()) {
          ids.push(...revokeHostsForToken(t.id, "enrollment_key_expired"));
        }
      }
      return Promise.resolve({ rows: ids.map((host_id) => ({ host_id })), rowCount: ids.length });
    }
    if (s.includes("FROM public.resolve_tenant_host_lease")) {
      const h = store.hosts.find((x) => x.host_secret_hash === values[0]);
      if (!h) return Promise.resolve({ rows: [], rowCount: 0 });
      const t = tokenForHost(h);
      const keyExpired = Boolean(t?.expires_at && new Date(t.expires_at) <= new Date());
      const keyRevoked = Boolean(t?.revoked_at);
      const active = !h.revoked_at && (!t || keyActive(t));
      return Promise.resolve({
        rows: [{
          host_id: h.id, tenant_id: h.tenant_id, host_uid: h.host_uid,
          active,
          revoked_at: h.revoked_at || null,
          revocation_reason: h.revocation_reason || (keyExpired ? "enrollment_key_expired" : keyRevoked ? "enrollment_key_revoked" : null),
          key_revoked: keyRevoked,
          key_expired: keyExpired,
        }],
        rowCount: 1,
      });
    }
    if (s.includes("FROM public.agent_enrollment_tokens t") && s.includes("LEFT JOIN public.tenant_users")) {
      let rows = s.includes("WHERE t.id =")
        ? store.tokens.filter((t) => t.id === values[0] && t.tenant_id === values[1])
        : store.tokens.filter((t) => t.tenant_id === values[0]);
      rows = rows.map((t) => ({
        ...enrich(store, t),
        connected_hosts: store.hosts.filter((h) => h.tenant_id === t.tenant_id && h.enrollment_key_id === t.id && !h.revoked_at).length,
      }));
      rows.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
      return Promise.resolve({ rows, rowCount: rows.length });
    }
    if (s.includes("INSERT INTO public.agent_enrollment_tokens (tenant_id, created_by_user_id, token_hash, name, expires_at)")) {
      const [tenant_id, created_by_user_id, token_hash, name, expires_at] = values;
      const row = {
        id: crypto.randomUUID(), tenant_id, name: name || null, token_prefix: token_hash.slice(0, 13),
        token_hash, created_by_user_id: created_by_user_id || null, created_by: null,
        created_at: new Date().toISOString(), last_used_at: null, expires_at: expires_at || null,
        revoked_at: null, enrollment_count: 0, used_at: null, reusable: true,
      };
      store.tokens.push(row);
      return Promise.resolve({ rows: [row], rowCount: 1 });
    }
    if (s.includes("INSERT INTO public.agent_enrollment_tokens")) {
      const [tenant_id, name, token_prefix, token_hash, created_by_user_id, created_by, expires_at] = values;
      const row = {
        id: crypto.randomUUID(), tenant_id, name, token_prefix, token_hash,
        created_by_user_id: created_by_user_id || null, created_by: created_by || null,
        created_at: new Date().toISOString(), last_used_at: null, expires_at: expires_at || null,
        revoked_at: null, enrollment_count: 0, used_at: null,
        reusable: s.includes(", true)") || s.includes("true)"),
      };
      store.tokens.push(row);
      return Promise.resolve({ rows: [row], rowCount: 1 });
    }
    if (s.includes("UPDATE public.agent_enrollment_tokens SET name")) {
      const row = store.tokens.find((t) => t.id === values[0] && t.tenant_id === values[1]);
      if (row) row.name = values[2];
      return Promise.resolve({ rows: row ? [row] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("UPDATE public.agent_enrollment_tokens SET revoked_at = COALESCE")) {
      const row = store.tokens.find((t) => t.id === values[0] && t.tenant_id === values[1]);
      if (row && !row.revoked_at) row.revoked_at = new Date().toISOString();
      return Promise.resolve({ rows: row ? [row] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("SELECT id, host_uid FROM public.tenant_hosts") && s.includes("enrollment_key_id")) {
      const rows = store.hosts.filter((h) => h.tenant_id === values[0] && h.enrollment_key_id === values[1] && !h.revoked_at);
      return Promise.resolve({ rows, rowCount: rows.length });
    }
    if (s.includes("SELECT public.revoke_hosts_for_enrollment_key")) {
      const ids = revokeHostsForToken(values[0], values[1] || "enrollment_key_revoked");
      return Promise.resolve({ rows: [{ disconnected_hosts: ids.length }], rowCount: 1 });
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
      const action = s.match(/'agent_[a-z_]+'/)?.[0]?.replaceAll("'", "");
      store.audit.push({
        tenant_id: values[0],
        actor_id: values[1],
        action,
        resource_type: s.includes("'tenant_host'") ? "tenant_host" : "agent_enrollment_token",
        resource_id: values[2],
        payload: JSON.parse(values[3]),
      });
      return Promise.resolve({ rows: [], rowCount: 1 });
    }
    if (s.includes("SELECT plan FROM public.tenants")) {
      return Promise.resolve({ rows: [{ plan: store.plan }], rowCount: 1 });
    }
    if (s.includes("SELECT count(*)::text AS n FROM public.tenant_hosts")) {
      const n = store.hosts.filter((h) => h.tenant_id === values[0] && !h.revoked_at).length;
      return Promise.resolve({ rows: [{ n: String(n) }], rowCount: 1 });
    }
    if (s.includes("FROM public.inspect_agent_enrollment_token")) {
      const t = store.tokens.find((x) => x.token_hash === values[0]);
      return Promise.resolve({
        rows: t ? [{ token_id: t.id, tenant_id: t.tenant_id, revoked_at: t.revoked_at, expires_at: t.expires_at, reusable: t.reusable }] : [],
        rowCount: t ? 1 : 0,
      });
    }
    if (s.includes("SELECT token_id, tenant_id, reusable FROM public.resolve_agent_enrollment_token")) {
      const row = store.tokens.find((t) => t.token_hash === values[0] && keyActive(t) && t.reusable);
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
        id: crypto.randomUUID(), tenant_id: values[0], host_uid: values[1], hostname: values[2],
        os_name: values[3], os_version: values[4], agent_version: values[5],
        host_secret_hash: values[6], probe_json: JSON.parse(values[7]),
        enrollment_key_id: values[8] || null, revocation_reason: null,
        last_probe_at: new Date().toISOString(), last_heartbeat_at: new Date().toISOString(),
        enrolled_at: new Date().toISOString(), revoked_at: null,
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
          probe_json: JSON.parse(values[7]), enrollment_key_id: values[8] || null,
          revocation_reason: null, last_probe_at: new Date().toISOString(),
          last_heartbeat_at: new Date().toISOString(), enrolled_at: new Date().toISOString(),
          revoked_at: null,
        });
      }
      return Promise.resolve({ rows: row ? [{ id: row.id }] : [], rowCount: row ? 1 : 0 });
    }
    if (s.includes("FROM public.tenant_hosts") && s.includes("ORDER BY created_at DESC")) {
      return Promise.resolve({ rows: store.hosts.map((h) => ({ ...h, host_secret_hash: undefined })), rowCount: store.hosts.length });
    }
    if (s.includes("SELECT host_id, tenant_id, host_uid FROM public.resolve_tenant_host_by_secret")) {
      const row = store.hosts.find((h) => h.host_secret_hash === values[0] && !h.revoked_at && (!tokenForHost(h) || keyActive(tokenForHost(h))));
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
    if (s.includes("DELETE FROM public.host_service_state")) {
      store.serviceStates = store.serviceStates.filter((state) => state.host_id !== values[1] || state.tenant_id !== values[0]);
      return Promise.resolve({ rows: [], rowCount: 0 });
    }
    if (s.includes("INSERT INTO public.host_service_state")) {
      for (const state of JSON.parse(values[2])) store.serviceStates.push({ tenant_id: values[0], host_id: values[1], ...state });
      return Promise.resolve({ rows: [], rowCount: store.serviceStates.length });
    }
    if (s.includes("UPDATE public.tenant_hosts") && s.includes("last_heartbeat_at = now()")) {
      const row = store.hosts.find((h) => h.id === values[0] && h.tenant_id === values[3] && !h.revoked_at);
      if (row) row.last_heartbeat_at = new Date().toISOString();
      return Promise.resolve({ rows: row ? [{ id: row.id }] : [], rowCount: row ? 1 : 0 });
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
    req.identity = {provider:"dev",...actor};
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

async function req(base, path, { method = "GET", body, bearer, headers: extraHeaders } = {}) {
  const headers = { ...(extraHeaders || {}) };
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
    assert.match(created.body.enroll_command, /^sudo sifi-agent enroll --server https?:\/\/[^\s]+$/);
    assert.ok(!created.body.enroll_command.includes("<NODE_BFF_ORIGIN>"));
    assert.ok(!created.body.enroll_command.includes(created.body.token));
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

test("admin manages keys, members cannot create/list/rename/revoke", async () => {
  const store = createStore();
  const srv = await startServer(store, OWNER);
  try {
    const created = await req(srv.base, "/api/agent/enrollment-tokens", { method: "POST", body: { name: "Alice key" } });
    const id = created.body.enrollment_token.id;
    const other = await startServer(store, MEMBER_B);
    try {
      const listedB = await req(other.base, "/api/agent/enrollment-tokens");
      assert.equal(listedB.status,403);
      assert.equal((await req(other.base,"/api/agent/enrollment-tokens",{method:"POST",body:{name:"Denied"}})).status,403);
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

test("enrollment token exchange binds key lineage; revocation immediately disconnects hosts", async () => {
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
      probe_json: { os: { id: "ubuntu", version_id: "24.04" }, systemd: { allowlisted_units: [{ unit: "ssh.service", active: "active" }] } },
    };
    const enrolled = await req(srv.base, "/api/agent/enroll", { method: "POST", body: enrollBody });
    assert.equal(enrolled.status, 201);
    assert.match(enrolled.body.host_secret, /^sifi_host_[A-Za-z0-9_-]{43}$/);
    assert.equal(enrolled.body.credential_path_hint, undefined);
    assert.equal(enrolled.body.probe_path_hint, undefined);
    assert.equal(enrolled.body.enrollment_key_id, tokenId);
    assert.equal(store.hosts[0].enrollment_key_id, tokenId);
    assert.equal(store.tokens[0].enrollment_count, 1);
    assert.ok(store.tokens[0].last_used_at);
    assert.deepEqual(store.serviceStates.map((state) => state.unit), ["ssh.service"]);

    const listed = await req(srv.base, "/api/agent/enrollment-tokens");
    assert.equal(listed.body.tokens[0].connected_hosts, 1);

    const hbBefore = await req(srv.base, "/api/agent/heartbeat", {
      method: "POST",
      bearer: enrolled.body.host_secret,
      body: { agent_version: "0.1.0", hostname: "web-01" },
    });
    assert.equal(hbBefore.status, 200);
    const probeBefore = await req(srv.base, "/api/agent/probe", {
      method: "POST",
      bearer: enrolled.body.host_secret,
      body: { probe_json: { admin_allowlist: ["192.0.2.9"], os: { id: "ubuntu", version_id: "24.04" }, systemd: { allowlisted_units: [{ unit: "nginx.service", active: "failed" }, { unit: "cron.service", active: "inactive" }] }, docker: { socket_present: false } } },
    });
    assert.equal(probeBefore.status, 200);
    assert.equal(store.hosts[0].probe_json.docker.socket_present, false);
    assert.equal(store.hosts[0].probe_json.admin_allowlist, undefined);
    assert.deepEqual(store.serviceStates.map((state) => `${state.unit}=${state.state}`), ["nginx.service=failed", "cron.service=inactive"]);
    assert.equal((await req(srv.base,"/api/agent/allowlist",{method:"PUT",bearer:enrolled.body.host_secret,body:{}})).status,404);

    const revoked = await req(srv.base, `/api/agent/enrollment-tokens/${tokenId}/revoke`, { method: "POST" });
    assert.equal(revoked.status, 200);
    assert.equal(revoked.body.enrollment_token.status, "revoked");
    assert.equal(revoked.body.disconnected_hosts, 1);
    assert.deepEqual(revoked.body.disconnected_host_ids, [enrolled.body.host_id]);
    assert.equal(store.hosts[0].revoked_at !== null, true);
    assert.equal(store.hosts[0].revocation_reason, "enrollment_key_revoked");
    assert.deepEqual(store.audit.map((a) => a.action), [
      "agent_enrollment_token_created",
      "agent_enrollment_token_revoked",
      "agent_host_disconnected",
    ]);

    const reEnroll = await req(srv.base, "/api/agent/enroll", { method: "POST", body: enrollBody });
    assert.equal(reEnroll.status, 401);
    assert.equal(reEnroll.body.error, "invalid_token");
    assert.equal(reEnroll.body.message, "Invalid token.");

    const hb = await req(srv.base, "/api/agent/heartbeat", {
      method: "POST",
      bearer: enrolled.body.host_secret,
      body: { agent_version: "0.1.0", hostname: "web-01" },
    });
    assert.equal(hb.status, 401);
    assert.equal(hb.body.error, "host_revoked");
    assert.equal(hb.body.reason, undefined);
    assert.ok(!JSON.stringify(hb.body).includes("enrollment_key_revoked"));

    const probe = await req(srv.base, "/api/agent/probe", {
      method: "POST",
      bearer: enrolled.body.host_secret,
      body: { probe_json: { os: { id: "ubuntu", version_id: "24.04" } } },
    });
    assert.equal(probe.status, 401);
    assert.equal(probe.body.reason, undefined);
    assert.equal(store.hosts[0].probe_json.docker.socket_present, false);
  } finally {
    await srv.close();
  }
});

test("revoking one key closes active host streams without affecting other keys or hosts", async () => {
  const store = createStore();
  const srv = await startServer(store, OWNER);
  try {
    const keyA = await req(srv.base, "/api/agent/enrollment-tokens", { method: "POST", body: { name: "Key A" } });
    const keyB = await req(srv.base, "/api/agent/enrollment-tokens", { method: "POST", body: { name: "Key B" } });
    const hostA = await req(srv.base, "/api/agent/enroll", {
      method: "POST",
      body: { enrollment_token: keyA.body.token, host_uid: "host-a", hostname: "a-01" },
    });
    const hostB = await req(srv.base, "/api/agent/enroll", {
      method: "POST",
      body: { enrollment_token: keyB.body.token, host_uid: "host-b", hostname: "b-01" },
    });
    assert.equal(hostA.status, 201);
    assert.equal(hostB.status, 201);

    const controller = new AbortController();
    const stream = await fetch(`${srv.base}/api/agent/stream`, {
      headers: { Authorization: `Bearer ${hostA.body.host_secret}` },
      signal: controller.signal,
    });
    assert.equal(stream.status, 200);
    assert.match(stream.headers.get("content-type") || "", /text\/event-stream/);
    const reader = stream.body.getReader();
    const decoder = new TextDecoder();
    const first = await reader.read();
    assert.match(decoder.decode(first.value), /event: connected/);

    const revoked = await req(srv.base, `/api/agent/enrollment-tokens/${keyA.body.enrollment_token.id}/revoke`, { method: "POST" });
    assert.equal(revoked.status, 200);
    assert.equal(revoked.body.disconnected_hosts, 1);
    assert.equal(revoked.body.closed_streams, 1);

    let streamText = "";
    for (let i = 0; i < 3 && !streamText.includes("event: revoked"); i += 1) {
      const chunk = await reader.read();
      if (chunk.done) break;
      streamText += decoder.decode(chunk.value);
    }
    assert.match(streamText, /event: revoked/);
    assert.ok(!streamText.includes("enrollment_key_revoked"));
    controller.abort();

    const leaseA = await req(srv.base, "/api/agent/lease", { bearer: hostA.body.host_secret });
    assert.equal(leaseA.status, 401);
    assert.equal(leaseA.body.error, "host_revoked");
    assert.equal(leaseA.body.reason, undefined);
    const leaseB = await req(srv.base, "/api/agent/lease", { bearer: hostB.body.host_secret });
    assert.equal(leaseB.status, 200);
    assert.equal(leaseB.body.host_id, hostB.body.host_id);
  } finally {
    await srv.close();
  }
});

test("expired enrollment key immediately disconnects hosts on next lease check", async () => {
  const prevSweep = process.env.SIFI_EXPIRY_SWEEP_INTERVAL_MS;
  process.env.SIFI_EXPIRY_SWEEP_INTERVAL_MS = "0";
  const store = createStore();
  const srv = await startServer(store, OWNER);
  try {
    const created = await req(srv.base, "/api/agent/enrollment-tokens", {
      method: "POST",
      body: { name: "Short key", expires_in_days: 30 },
    });
    const enrolled = await req(srv.base, "/api/agent/enroll", {
      method: "POST",
      body: { enrollment_token: created.body.token, host_uid: "expiry-host", hostname: "exp-01" },
    });
    assert.equal(enrolled.status, 201);
    store.tokens[0].expires_at = new Date(Date.now() - 1000).toISOString();

    const hb = await req(srv.base, "/api/agent/heartbeat", {
      method: "POST",
      bearer: enrolled.body.host_secret,
      body: { agent_version: "0.1.0", hostname: "exp-01" },
    });
    assert.equal(hb.status, 401);
    assert.equal(hb.body.error, "host_expired");
    assert.equal(hb.body.reason, undefined);
    assert.equal(store.hosts[0].revocation_reason, "enrollment_key_expired");

    const reEnroll = await req(srv.base, "/api/agent/enroll", {
      method: "POST",
      body: { enrollment_token: created.body.token, host_uid: "expiry-host-2", hostname: "exp-02" },
    });
    assert.equal(reEnroll.status, 401);
    assert.equal(reEnroll.body.error, "invalid_token");
    assert.equal(reEnroll.body.message, "Invalid token.");
  } finally {
    await srv.close();
    if (prevSweep === undefined) delete process.env.SIFI_EXPIRY_SWEEP_INTERVAL_MS;
    else process.env.SIFI_EXPIRY_SWEEP_INTERVAL_MS = prevSweep;
  }
});

test("tenant login tokens cannot enroll hosts; single-use enrollment still works", async () => {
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
    assert.equal(first.status, 401);
    assert.equal(store.legacyTenantTokens[0].last_used_at, null);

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

test("enrollment is rate limited per IP and stream/heartbeat require a valid lease", async () => {
  const store = createStore();
  const srv = await startServer(store, OWNER);
  const ip = `203.0.113.${Math.floor(Math.random() * 200) + 20}`;
  const headers = { "X-Forwarded-For": ip };
  try {
    const stream = await fetch(`${srv.base}/api/agent/stream`, { headers: { "X-Forwarded-For": ip } });
    assert.equal(stream.status, 401);
    const hb = await req(srv.base, "/api/agent/heartbeat", {
      method: "POST",
      headers,
      bearer: "sifi_host_invalid",
      body: { agent_version: "0.1.0" },
    });
    assert.equal(hb.status, 401);

    let sawRateLimit = false;
    for (let i = 0; i < 12; i += 1) {
      const res = await req(srv.base, "/api/agent/enroll", {
        method: "POST",
        headers,
        body: { enrollment_token: `sifi_tok_${"a".repeat(43)}`, host_uid: `probe-${i}`, hostname: "probe-01" },
      });
      if (res.status === 429) {
        sawRateLimit = true;
        assert.equal(res.body.error, "rate_limited");
        break;
      }
      assert.equal(res.status, 401);
      assert.equal(res.body.error, "invalid_token");
      assert.equal(res.body.message, "Invalid token.");
    }
    assert.equal(sawRateLimit, true);
  } finally {
    await srv.close();
  }
});
