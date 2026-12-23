import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import type { TenantRequest } from "./tenantAuth.js";
import { requireIdentity, type IdentityRequest } from "./identityAuth.js";
import { createPgPool } from "./dbConfig.js";

function asyncRoute<T extends Request = TenantRequest>(handler: (req: T, res: Response) => Promise<unknown>) {
  return (req: Request, res: Response) => {
    Promise.resolve(handler(req as T, res)).catch((err) => {
      const msg = err instanceof Error ? err.message : "unknown_error";
      console.error("[agent] handler failed", msg);
      if (!res.headersSent) res.status(500).json({ ok: false, error: "internal_error" });
    });
  };
}

let pool: Pool | null = null;
function getPool(): Pool {
  if (pool) return pool;
  pool = createPgPool({
    max: 4,
    hostEnv: ["POSTGRES_HOST", "PGHOST"],
    portEnv: ["POSTGRES_PORT", "PGPORT"],
    databaseEnv: ["POSTGRES_DB", "PGDATABASE"],
    userEnv: ["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"],
    passwordEnv: ["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"],
  });
  return pool;
}

function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function timingSafeEqualHex(aHex: string, bHex: string): boolean {
  const a = Buffer.from(aHex, "hex");
  const b = Buffer.from(bHex, "hex");
  if (a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}

function parseBearer(req: Request): string {
  const auth = req.header("authorization") || "";
  return auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
}

function asObject(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

const ENROLL_TOKEN_RE = /^sifi_tok_[A-Za-z0-9_-]{43}$/;
const enrollAttempts = new Map<string, { count: number; resetAt: number }>();

function getClientIp(req: Request): string {
  const xf = req.headers["x-forwarded-for"];
  const raw = Array.isArray(xf) ? xf[0] : (xf || req.socket.remoteAddress || "unknown");
  return String(raw).split(",")[0].trim().slice(0, 128) || "unknown";
}

function checkEnrollRateLimit(ip: string): boolean {
  const now = Date.now();
  const windowMs = 60_000;
  const max = 10;
  const cur = enrollAttempts.get(ip);
  if (!cur || cur.resetAt <= now) {
    enrollAttempts.set(ip, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (cur.count >= max) return false;
  cur.count += 1;
  return true;
}

function pruneEnrollAttempts() {
  const now = Date.now();
  if (enrollAttempts.size < 500) return;
  for (const [k, v] of enrollAttempts) {
    if (v.resetAt <= now) enrollAttempts.delete(k);
  }
}

function asString(value: unknown, max = 256): string | null {
  if (typeof value !== "string") return null;
  const v = value.trim();
  if (!v) return null;
  return v.slice(0, max);
}

function sanitizeProbeJson(input: unknown): Record<string, unknown> {
  const src = asObject(input);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(src)) {
    if (/secret|token|password|api[_-]?key|private|env/i.test(k)) continue;
    if (typeof v === "string") out[k] = v.slice(0, 2000);
    else if (typeof v === "number" || typeof v === "boolean" || v === null) out[k] = v;
    else if (Array.isArray(v)) out[k] = v.slice(0, 200).map((x) => (typeof x === "string" ? x.slice(0, 500) : x));
    else if (v && typeof v === "object") out[k] = asObject(v);
  }
  return out;
}

async function resolveHostFromBearer(req: Request): Promise<{ hostId: string; tenantId: string; hostUid: string } | null> {
  const token = parseBearer(req);
  if (!token.startsWith("sifi_host_")) return null;
  const tokenHash = sha256Hex(token);
  const r = await getPool().query<{ host_id: string; tenant_id: string; host_uid: string }>(
    "SELECT host_id, tenant_id, host_uid FROM public.resolve_tenant_host_by_secret($1)",
    [tokenHash]
  );
  const row = r.rows[0];
  if (!row) return null;
  return { hostId: row.host_id, tenantId: row.tenant_id, hostUid: row.host_uid };
}

function maskTokenPrefix(prefix: string | null | undefined): string | null {
  if (!prefix) return null;
  return `${prefix}••••••••`;
}

function newTenantAuthToken(): { raw: string; prefix: string; hash: string } {
  const raw = `sifi_tok_${crypto.randomBytes(32).toString("base64url")}`;
  return { raw, prefix: raw.slice(0, 13), hash: sha256Hex(raw) };
}

export const agentRouter = Router();

// Tenant auth token model: one active token per tenant (revoked on regenerate). Raw token is returned only on regenerate.
agentRouter.get("/api/agent/auth-token", requireIdentity, asyncRoute(async (req: IdentityRequest, res) => {
  const tenantId = req.tenantId!;
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const r = await client.query<{ token_prefix: string; created_at: string }>(
      `SELECT token_prefix, created_at
       FROM public.tenant_auth_tokens
       WHERE tenant_id = $1::uuid AND revoked_at IS NULL
       ORDER BY created_at DESC
       LIMIT 1`,
      [tenantId]
    );
    await client.query("COMMIT");
    const row = r.rows[0];
    if (!row) return res.json({ ok: true, status: "none", token_prefix: null, created_at: null });
    return res.json({ ok: true, status: "active", token_prefix: row.token_prefix, token_masked: maskTokenPrefix(row.token_prefix), created_at: row.created_at });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

agentRouter.post("/api/agent/auth-token/regenerate", requireIdentity, asyncRoute(async (req: IdentityRequest, res) => {
  const tenantId = req.tenantId!;
  const token = newTenantAuthToken();
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await client.query(
      `UPDATE public.tenant_auth_tokens
       SET revoked_at = now()
       WHERE tenant_id = $1::uuid AND revoked_at IS NULL`,
      [tenantId]
    );
    const createdBy = req.identity?.email || null;
    const ins = await client.query<{ created_at: string }>(
      `INSERT INTO public.tenant_auth_tokens (tenant_id, token_prefix, token_hash, created_by)
       VALUES ($1::uuid, $2, $3, $4)
       RETURNING created_at`,
      [tenantId, token.prefix, token.hash, createdBy]
    );
    await client.query("COMMIT");
    return res.status(201).json({
      ok: true,
      status: "active",
      token: token.raw,
      token_prefix: token.prefix,
      token_masked: maskTokenPrefix(token.prefix),
      created_at: ins.rows[0]?.created_at,
      note: "Shown once. Previous token is immediately revoked. Already-enrolled servers remain connected.",
    });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

// Legacy per-request enrollment token endpoint (kept for compatibility). Prefer tenant auth token.
agentRouter.post("/api/agent/tokens", requireIdentity, asyncRoute(async (req: IdentityRequest, res) => {
  const tenantId = req.tenantId!;
  const label = asString(req.body?.label, 120);
  const ttlMinutesRaw = Number(req.body?.ttl_minutes ?? 30);
  const ttlMinutes = Number.isFinite(ttlMinutesRaw) ? Math.min(1440, Math.max(5, Math.trunc(ttlMinutesRaw))) : 30;
  const rawToken = `sifi_enroll_${crypto.randomBytes(24).toString("base64url")}`;
  const tokenHash = sha256Hex(rawToken);
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    // Best-effort actor lookup (session identity may not carry user id); keep nullable.
    let createdBy: string | null = null;
    const email = req.identity?.email;
    if (email) {
      const u = await client.query<{ id: string }>(
        "SELECT id FROM public.tenant_users WHERE tenant_id = $1::uuid AND lower(email) = lower($2) LIMIT 1",
        [tenantId, email]
      );
      createdBy = u.rows[0]?.id ?? null;
    }
    const ins = await client.query<{ id: string; expires_at: string; created_at: string }>(
      `INSERT INTO public.agent_enrollment_tokens (tenant_id, created_by_user_id, token_hash, label, expires_at)
       VALUES ($1::uuid, $2::uuid, $3, $4, now() + ($5::text || ' minutes')::interval)
       RETURNING id, expires_at, created_at`,
      [tenantId, createdBy, tokenHash, label, String(ttlMinutes)]
    );
    await client.query("COMMIT");
    const row = ins.rows[0];
    return res.status(201).json({
      ok: true,
      enrollment_token: rawToken,
      token_id: row?.id,
      tenant_id: tenantId,
      expires_at: row?.expires_at,
      created_at: row?.created_at,
    });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

agentRouter.get("/api/agent/hosts", requireIdentity, asyncRoute(async (req: IdentityRequest, res) => {
  const tenantId = req.tenantId!;
  const limitRaw = Number(req.query?.limit ?? 50);
  const limit = Number.isFinite(limitRaw) ? Math.min(200, Math.max(1, Math.trunc(limitRaw))) : 50;
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const r = await client.query(
      `SELECT id, host_uid, hostname, os_name, os_version, agent_version, probe_json,
              last_heartbeat_at, last_probe_at, enrolled_at, revoked_at, created_at, updated_at
       FROM public.tenant_hosts
       WHERE tenant_id = $1::uuid
       ORDER BY created_at DESC
       LIMIT $2`,
      [tenantId, limit]
    );
    await client.query("COMMIT");
    return res.json({ ok: true, hosts: r.rows });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

agentRouter.post("/api/agent/enroll", async (req: Request, res: Response) => {
  const ip = getClientIp(req);
  try {
    pruneEnrollAttempts();
  } catch {
    // best-effort pruning; do not block enrollment
  }
  if (!checkEnrollRateLimit(ip)) {
    return res.status(429).json({ error: "rate_limited", message: "Too many enrollment attempts. Wait a minute and try again." });
  }

  const rawToken = (req.body as Record<string, unknown> | undefined)?.enrollment_token;
  const hostUid = asString((req.body as Record<string, unknown> | undefined)?.host_uid, 256);
  const hostname = asString((req.body as Record<string, unknown> | undefined)?.hostname, 256);
  const osName = asString((req.body as Record<string, unknown> | undefined)?.os_name, 128);
  const osVersion = asString((req.body as Record<string, unknown> | undefined)?.os_version, 256);
  const agentVersion = asString((req.body as Record<string, unknown> | undefined)?.agent_version, 64);
  const probeJson = sanitizeProbeJson((req.body as Record<string, unknown> | undefined)?.probe_json);

  // a) missing / non-string / empty
  if (typeof rawToken !== "string" || rawToken.trim().length === 0) {
    return res.status(400).json({ error: "invalid_token", message: "Auth token is required." });
  }
  const enrollmentToken = rawToken.trim();
  // basic request shape (validated before token-auth outcome to avoid token validity leak)
  if (!hostUid) {
    return res.status(400).json({ error: "invalid_request", message: "host_uid is required." });
  }
  // b) strict format pre-check (sifi_tok_ + 32 bytes base64url = 43 chars)
  if (!ENROLL_TOKEN_RE.test(enrollmentToken)) {
    return res.status(401).json({ error: "invalid_token", message: "Auth token is invalid or revoked." });
  }

  const client = await getPool().connect();
  try {
    // c) hash input
    const tokenHash = sha256Hex(enrollmentToken);

    await client.query("BEGIN");
    // lookup by hash (active token)
    const resolved = await client.query<{ token_id: string; tenant_id: string; token_hash: string }>(
      `SELECT id AS token_id, tenant_id, token_hash
       FROM public.tenant_auth_tokens
       WHERE token_hash = $1
       LIMIT 1`,
      [tokenHash]
    );
    const row = resolved.rows[0];
    // d) not found OR revoked OR timing-safe mismatch -> same generic 401
    const activeCheck = row
      ? await client.query<{ ok: number }>(
          "SELECT 1 AS ok FROM public.tenant_auth_tokens WHERE id = $1::uuid AND revoked_at IS NULL LIMIT 1",
          [row.token_id]
        )
      : null;
    const isActive = !!activeCheck && activeCheck.rowCount === 1;
    const hashMatches = !!row && timingSafeEqualHex(row.token_hash, tokenHash);
    if (!row || !isActive || !hashMatches) {
      await client.query("ROLLBACK");
      return res.status(401).json({ error: "invalid_token", message: "Auth token is invalid or revoked." });
    }

    const tenantId = row.tenant_id;
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);

    // e) anti-clone: host_uid already bound to active host in this tenant
    const existing = await client.query<{ id: string; revoked_at: string | null }>(
      `SELECT id, revoked_at FROM public.tenant_hosts
       WHERE tenant_id = $1::uuid AND host_uid = $2
       LIMIT 1
       FOR UPDATE`,
      [tenantId, hostUid]
    );
    if (existing.rows[0] && !existing.rows[0].revoked_at) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "host_already_bound", message: "This host is already enrolled to another workspace." });
    }

    const hostSecret = `sifi_host_${crypto.randomBytes(32).toString("base64url")}`;
    const hostSecretHash = sha256Hex(hostSecret);

    let hostId: string;
    if (existing.rows[0]?.id) {
      const upd = await client.query<{ id: string }>(
        `UPDATE public.tenant_hosts
         SET hostname = $3, os_name = $4, os_version = $5, agent_version = $6,
             host_secret_hash = $7, probe_json = $8::jsonb, last_probe_at = now(),
             enrolled_at = now(), revoked_at = NULL, updated_at = now()
         WHERE id = $1::uuid AND tenant_id = $2::uuid
         RETURNING id`,
        [existing.rows[0].id, tenantId, hostname, osName, osVersion, agentVersion, hostSecretHash, JSON.stringify(probeJson)]
      );
      hostId = upd.rows[0].id;
    } else {
      const ins = await client.query<{ id: string }>(
        `INSERT INTO public.tenant_hosts
           (tenant_id, host_uid, hostname, os_name, os_version, agent_version, host_secret_hash, probe_json, last_probe_at)
         VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8::jsonb, now())
         RETURNING id`,
        [tenantId, hostUid, hostname, osName, osVersion, agentVersion, hostSecretHash, JSON.stringify(probeJson)]
      );
      hostId = ins.rows[0].id;
    }

    await client.query("COMMIT");
    return res.status(201).json({
      ok: true,
      tenant_id: tenantId,
      host_id: hostId,
      host_uid: hostUid,
      host_secret: hostSecret,
      credential_path_hint: "/etc/sifi/credentials.json",
    });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    // Never log raw token/body.
    console.error("[agent] enroll failed", err instanceof Error ? err.message : "unknown_error");
    if (!res.headersSent) {
      return res.status(500).json({ error: "internal_error", message: "Enrollment failed. Please try again." });
    }
    return;
  } finally {
    client.release();
  }
});

agentRouter.post("/api/agent/heartbeat", asyncRoute(async (req, res) => {
  const host = await resolveHostFromBearer(req);
  if (!host) return res.status(401).json({ ok: false, error: "invalid_host_secret" });
  const agentVersion = asString(req.body?.agent_version, 64);
  const hostname = asString(req.body?.hostname, 256);
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [host.tenantId]);
    await client.query(
      `UPDATE public.tenant_hosts
       SET last_heartbeat_at = now(), updated_at = now(),
           agent_version = COALESCE($2, agent_version),
           hostname = COALESCE($3, hostname)
       WHERE id = $1::uuid AND tenant_id = $4::uuid AND revoked_at IS NULL`,
      [host.hostId, agentVersion, hostname, host.tenantId]
    );
    await client.query("COMMIT");
    return res.json({ ok: true, host_id: host.hostId, tenant_id: host.tenantId });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

agentRouter.post("/api/agent/probe", asyncRoute(async (req, res) => {
  const host = await resolveHostFromBearer(req);
  if (!host) return res.status(401).json({ ok: false, error: "invalid_host_secret" });
  const probeJson = sanitizeProbeJson(req.body?.probe_json);
  const agentVersion = asString(req.body?.agent_version, 64);
  const hostname = asString(req.body?.hostname, 256);
  const osName = asString(req.body?.os_name, 128);
  const osVersion = asString(req.body?.os_version, 256);
  if (Object.keys(probeJson).length === 0) {
    return res.status(400).json({ ok: false, error: "invalid_probe_json" });
  }
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [host.tenantId]);
    const r = await client.query<{ id: string }>(
      `UPDATE public.tenant_hosts
       SET probe_json = $2::jsonb, last_probe_at = now(), updated_at = now(),
           agent_version = COALESCE($3, agent_version),
           hostname = COALESCE($4, hostname),
           os_name = COALESCE($5, os_name),
           os_version = COALESCE($6, os_version)
       WHERE id = $1::uuid AND tenant_id = $7::uuid AND revoked_at IS NULL
       RETURNING id`,
      [host.hostId, JSON.stringify(probeJson), agentVersion, hostname, osName, osVersion, host.tenantId]
    );
    await client.query("COMMIT");
    if (!r.rows[0]) return res.status(404).json({ ok: false, error: "host_not_found" });
    return res.json({ ok: true, host_id: host.hostId, tenant_id: host.tenantId });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));
