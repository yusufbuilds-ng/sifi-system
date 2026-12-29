const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const {
  classifyIdentityToken,
  createRequireIdentity,
} = require("../dist/identityAuth.js");
const {
  issueOpaqueToken,
  revokeOpaqueToken,
  sha256Hex,
} = require("../dist/opaqueTokens.js");
const { redactLogText } = require("../dist/logRedact.js");

const SECRET = "identity-hmac-test-secret-0123456789";
const testSourceGuard = async () => true;
const testRequireIdentity = (db) => createRequireIdentity(db, testSourceGuard);
const TENANT = "2260b103-0000-0000-0000-000000007fdd";
const TOKEN_ID = "11111111-1111-4111-8111-111111111111";
const USER = crypto.randomUUID();
const MEMBERSHIP = {user_id:USER,
  tenant_id: TENANT,
  role: "owner",
  email: "owner@sifi.test",
};

process.env.SESSION_SIGNING_SECRET = SECRET;

function signHmac(payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  const sig = crypto.createHmac("sha256", SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function rawOpaqueToken() {
  return `sifi_tok_${crypto.randomBytes(32).toString("base64url")}`;
}

function membershipRow(tenantId = TENANT) {
  return { ...MEMBERSHIP, tenant_id: tenantId };
}

function makeDb({ tokens = [], memberships = [membershipRow()] } = {}) {
  const queries = [];
  return {
    queries,
    async query(sql, values = []) {
      queries.push({ sql, values });
      if (sql.includes("resolve_beta_token")) {
        const hash = values[0];
        const now = Date.now();
        const row = tokens.find(
          (t) =>
            t.token_hash === hash &&
            t.revoked_at === null &&
            (t.expires_at === null || new Date(t.expires_at).getTime() > now)
        );
        return {
          rows: row ? [{ ...MEMBERSHIP, token_id: row.id, tenant_id: row.tenant_id, scopes: row.scopes || [] }] : [],
          rowCount: row ? 1 : 0,
        };
      }
      if (sql.includes("resolve_beta_session")) {
        const row = memberships.find((m) => m.tenant_id === values[0]);
        return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
      }
      throw new Error(`unexpected query: ${sql}`);
    },
  };
}

function makeReq(authorization) {
  return {
    socket:{remoteAddress:"127.0.0.1"},
    header(name) {
      return name.toLowerCase() === "authorization" ? authorization : "";
    },
  };
}

function runMiddleware(middleware, authorization) {
  const req = makeReq(authorization);
  return new Promise((resolve) => {
    const res = {
      statusCode: 200,
      headersSent: false,
      body: undefined,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(body) {
        this.body = body;
        resolve({ status: this.statusCode, body, nextCalled: false, req });
        return this;
      },
    };
    middleware(req, res, (err) => {
      resolve({ status: res.statusCode, body: res.body, nextCalled: true, err, req });
    });
  });
}

function activeOpaqueRow(raw, overrides = {}) {
  return {
    id: TOKEN_ID,
    tenant_id: TENANT,
    token_hash: sha256Hex(raw),
    scopes: ["chat:write", "chat:read"],
    created_at: new Date().toISOString(),
    expires_at: null,
    revoked_at: null,
    last_used_at: null,
    ...overrides,
  };
}

test("classifyIdentityToken enforces strictly two formats", () => {
  assert.equal(classifyIdentityToken(rawOpaqueToken()), "opaque");
  assert.equal(classifyIdentityToken("abc.def"), "hmac");
  assert.equal(classifyIdentityToken("sifi_tok_short"), "opaque");
  assert.equal(classifyIdentityToken("sifi_enroll_abc"), "invalid");
  assert.equal(classifyIdentityToken("h.p.s"), "invalid");
  assert.equal(classifyIdentityToken("plain-token"), "invalid");
  assert.equal(classifyIdentityToken(""), "invalid");
});

test("valid HMAC <payload>.<sig> token is accepted", async () => {
  const db = makeDb();
  const token = signHmac({ tid: TENANT, uid: USER, sid: TOKEN_ID, exp: Math.floor(Date.now() / 1000) + 3600, src: "bootstrap" });
  const out = await runMiddleware(testRequireIdentity(db), `Bearer ${token}`);
  assert.equal(out.nextCalled, true);
  assert.equal(out.req.tenantId, TENANT);
  assert.equal(out.req.identity.provider, "dev");
  assert.equal(out.req.identity.role, "owner");
  assert.equal(out.req.identity.subject, "dev:"+USER);
});

test("tampered or expired HMAC token returns 401 invalid_identity", async () => {
  const db = makeDb();
  const mw = testRequireIdentity(db);
  const valid = signHmac({ tid: TENANT, uid: USER, sid: TOKEN_ID, exp: Math.floor(Date.now() / 1000) + 3600, src: "bootstrap" });
  const [payload, sig] = valid.split(".");
  const tamperedSig = `${payload}.${sig.slice(0, -1)}${sig.endsWith("A") ? "B" : "A"}`;
  const tamperedPayload = `${Buffer.from(JSON.stringify({ tid: TENANT, uid: USER, sid: TOKEN_ID, exp: Math.floor(Date.now() / 1000) + 3600, src: "sso" })).toString("base64url")}.${sig}`;
  const expired = signHmac({ tid: TENANT, uid: USER, sid: TOKEN_ID, exp: Math.floor(Date.now() / 1000) - 60, src: "bootstrap" });

  for (const token of [tamperedSig, tamperedPayload, expired]) {
    const out = await runMiddleware(mw, `Bearer ${token}`);
    assert.equal(out.status, 401);
    assert.deepEqual(out.body, { ok: false, error: "invalid_identity" });
    assert.equal(out.nextCalled, false);
  }
  assert.equal(db.queries.length, 0);
});

test("valid sifi_tok_* is accepted without mutating or overwriting the row", async () => {
  const raw = rawOpaqueToken();
  const hash = sha256Hex(raw);
  const db = makeDb({ tokens: [activeOpaqueRow(raw)] });
  const out = await runMiddleware(testRequireIdentity(db), `Bearer ${raw}`);
  assert.equal(out.nextCalled, true);
  assert.equal(out.req.tenantId, TENANT);
  assert.equal(out.req.identity.provider, "opaque");
  assert.equal(out.req.identity.subject, `token:${TOKEN_ID}`);
  assert.deepEqual(out.req.identity.scopes, ["chat:write", "chat:read"]);

  const resolver = db.queries.find((q) => q.sql.includes("resolve_beta_token"));
  assert.ok(resolver);
  assert.deepEqual(resolver.values, [hash]);
  assert.ok(!JSON.stringify(db.queries).includes(raw));
  assert.ok(db.queries.every((q) => !/^\s*(INSERT|UPDATE|DELETE)\b/i.test(q.sql)));
});

test("revoked, expired, or unknown sifi_tok_* returns 401 invalid_identity", async () => {
  const revokedRaw = rawOpaqueToken();
  const expiredRaw = rawOpaqueToken();
  const unknownRaw = rawOpaqueToken();
  const db = makeDb({
    tokens: [
      activeOpaqueRow(revokedRaw, { revoked_at: new Date(Date.now() - 1000).toISOString() }),
      activeOpaqueRow(expiredRaw, { expires_at: new Date(Date.now() - 1000).toISOString() }),
    ],
  });
  const mw = testRequireIdentity(db);

  for (const token of [revokedRaw, expiredRaw, unknownRaw]) {
    const out = await runMiddleware(mw, `Bearer ${token}`);
    assert.equal(out.status, 401);
    assert.deepEqual(out.body, { ok: false, error: "invalid_identity" });
    assert.equal(out.nextCalled, false);
  }
});

test("malformed or unknown token formats return 401 invalid_identity without DB lookup", async () => {
  const db = makeDb();
  const mw = testRequireIdentity(db);
  for (const header of [
    "",
    "Bearer ",
    "Basic abc.def",
    "Bearer not-a-token",
    "Bearer header.payload.sig",
    "Bearer sifi_enroll_abcdef",
  ]) {
    const out = await runMiddleware(mw, header);
    assert.equal(out.status, 401);
    assert.deepEqual(out.body, { ok: false, error: "invalid_identity" });
    assert.equal(out.nextCalled, false);
  }
  assert.equal(db.queries.length, 0);

  const malformedOpaque = await runMiddleware(mw, "Bearer sifi_tok_bad!!chars");
  assert.equal(malformedOpaque.status, 401);
  assert.deepEqual(malformedOpaque.body, { ok: false, error: "invalid_identity" });
  assert.equal(db.queries.length, 1);
});

test("identity middleware never logs raw tokens, hashes, or secrets", async () => {
  const raw = rawOpaqueToken();
  const hash = sha256Hex(raw);
  const db = {
    async query() {
      throw new Error(`db failure token=${raw} sha256=${hash} SECRET=${SECRET}`);
    },
  };
  const errors = [];
  const original = console.error;
  console.error = (...args) => errors.push(args.join(" "));
  try {
    const out = await runMiddleware(testRequireIdentity(db), `Bearer ${raw}`);
    assert.equal(out.status, 503);
    assert.deepEqual(out.body, { ok: false, error: "identity_unavailable" });
  } finally {
    console.error = original;
  }
  const output = errors.join(" ");
  assert.ok(output.length > 0);
  assert.ok(!output.includes(raw));
  assert.ok(!output.includes(hash));
  assert.ok(!output.includes(SECRET));
  assert.ok(output.includes("[REDACTED]"));
  assert.ok(redactLogText(raw).includes("[REDACTED_TOKEN]"));
});

test("identity auth applies the source guard to owners while members retain access", async () => {
  const ownerDb = makeDb();
  const ownerToken = signHmac({ tid: TENANT, uid: USER, sid: TOKEN_ID, exp: Math.floor(Date.now() / 1000) + 3600, src: "bootstrap" });
  const ownerGuard = async (_req, res, role) => {
    if (role === "owner") {
      res.status(403).json({ error: "admin_network_required" });
      return false;
    }
    return true;
  };
  const denied = await runMiddleware(createRequireIdentity(ownerDb, ownerGuard), `Bearer ${ownerToken}`);
  assert.equal(denied.status, 403);
  assert.deepEqual(denied.body, { error: "admin_network_required" });

  const memberDb = makeDb({ memberships: [{ ...membershipRow(), role: "member" }] });
  const allowed = await runMiddleware(createRequireIdentity(memberDb, ownerGuard), `Bearer ${ownerToken}`);
  assert.equal(allowed.nextCalled, true);
  assert.equal(allowed.req.identity.role, "member");
});

test("issueOpaqueToken inserts a new hashed row and revokes old active row", async () => {
  const queries = [];
  const client = {
    release() {},
    async query(sql, values = []) {
      queries.push({ sql, values });
      if (/^\s*INSERT\b/i.test(sql)) {
        return {
          rows: [{
            id: TOKEN_ID,
            tenant_id: TENANT,
            token_prefix: values[1],
            scopes: values[3],
            created_at: new Date().toISOString(),
            expires_at: null,
            revoked_at: null,
            last_used_at: null,
          }],
          rowCount: 1,
        };
      }
      return { rows: [], rowCount: 0 };
    },
  };
  const db = {
    async query(sql, values = []) {
      queries.push({ sql, values });
      return { rows: [], rowCount: 0 };
    },
    async connect() {
      return client;
    },
  };

  const issued = await issueOpaqueToken({ userId:USER, tenantId: TENANT, scopes: ["chat:write"] }, db);
  assert.ok(issued.raw.startsWith("sifi_tok_"));
  assert.equal(issued.token.scopes.length, 1);

  const sqlText = queries.map((q) => q.sql).join("\n");
  const valuesText = queries.map((q) => q.values || []).flat().join("\n");
  assert.ok(sqlText.includes("SET revoked_at = now()"));
  assert.ok(sqlText.includes("INSERT INTO public.tenant_auth_tokens"));
  assert.ok(!sqlText.includes(issued.raw));
  assert.ok(!valuesText.includes(issued.raw));
  assert.ok(valuesText.includes(sha256Hex(issued.raw)));
});

test("issueOpaqueToken with graceSeconds extends old expiry without overwriting hashes", async () => {
  const queries = [];
  const client = {
    release() {},
    async query(sql, values = []) {
      queries.push({ sql, values });
      if (/^\s*INSERT\b/i.test(sql)) {
        return { rows: [{ id: TOKEN_ID, tenant_id: TENANT, token_prefix: values[1], scopes: [] }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
  };
  const db = {
    async query(sql, values = []) {
      queries.push({ sql, values });
      return { rows: [], rowCount: 0 };
    },
    async connect() {
      return client;
    },
  };

  await issueOpaqueToken({ userId:USER, tenantId: TENANT, graceSeconds: 60 }, db);
  const update = queries.find((q) => /^\s*UPDATE\b/i.test(q.sql));
  assert.ok(update);
  assert.ok(update.sql.includes("SET expires_at = LEAST"));
  assert.ok(!update.sql.includes("SET revoked_at"));
  assert.ok(queries.some((q) => /^\s*INSERT INTO public\.tenant_auth_tokens\b/i.test(q.sql)));
});

test("revokeOpaqueToken explicitly sets revoked_at", async () => {
  const queries = [];
  const db = {
    async query(sql, values = []) {
      queries.push({ sql, values });
      return { rows: [{ id: TOKEN_ID }], rowCount: 1 };
    },
  };
  const count = await revokeOpaqueToken({ tenantId: TENANT, tokenId: TOKEN_ID }, db);
  assert.equal(count, 1);
  assert.equal(queries.length, 1);
  assert.ok(queries[0].sql.includes("SET revoked_at = now()"));
  assert.ok(!/^\s*DELETE\b/i.test(queries[0].sql));
});

test("tenant-only and mismatched membership sessions are denied", async () => {
  const {resolveToken} = require("../dist/identityAuth.js");
  process.env.SESSION_SIGNING_SECRET = SECRET;
  const claims = {tid:TENANT,exp:Math.floor(Date.now()/1000)+60,src:"bootstrap"};
  const db = {query:async()=>({rows:[MEMBERSHIP]})};
  assert.equal(await resolveToken(signHmac(claims),db),null);
  for (const mismatch of [{tid:crypto.randomUUID()},{uid:crypto.randomUUID()}]) {
    assert.equal(await resolveToken(signHmac({...claims,uid:USER,sid:TOKEN_ID,...mismatch}),db),null);
  }
  assert.equal(await resolveToken(signHmac({...claims,uid:USER,sid:TOKEN_ID}),{query:async()=>({rows:[]})}),null);
});
