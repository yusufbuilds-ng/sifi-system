import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import { requireIdentity, type IdentityRequest } from "./identityAuth.js";
import { createPgPool } from "./dbConfig.js";
import { redactLogText } from "./logRedact.js";
import {
  LEGACY_ENROLL_TOKEN_RE,
  MULTI_ENROLL_TOKEN_RE,
  canManageToken,
  generateEnrollmentToken,
  isPrivilegedRole,
  maskTokenPrefix,
  parseCreateTokenInput,
  serializeEnrollmentToken,
  visibleTokens,
  type EnrollmentTokenRow,
  type TokenActor,
} from "./agentTokenPolicy.js";

interface Queryable {
  query<T = Record<string, unknown>>(text: string, values?: unknown[]): Promise<{ rows: T[]; rowCount?: number | null }>;
}

interface Client extends Queryable {
  release(): void;
}

interface DbLike extends Queryable {
  connect(): Promise<Client>;
}

export interface AgentRouterOptions {
  pool?: DbLike;
  identityMiddleware?: (req: Request, res: Response, next: (err?: unknown) => void) => void;
}

function asyncRoute<T extends Request = IdentityRequest>(handler: (req: T, res: Response) => Promise<unknown>) {
  return (req: Request, res: Response) => {
    Promise.resolve(handler(req as T, res)).catch((err) => {
      const msg = err instanceof Error ? err.message : "unknown_error";
      console.error("[agent] handler failed", redactLogText(msg));
      if (!res.headersSent) res.status(500).json({ ok: false, error: "internal_error" });
    });
  };
}

let defaultPool: Pool | null = null;
function getPool(): DbLike {
  if (defaultPool) return defaultPool;
  defaultPool = createPgPool({
    max: 4,
    hostEnv: ["POSTGRES_HOST", "PGHOST"],
    portEnv: ["POSTGRES_PORT", "PGPORT"],
    databaseEnv: ["POSTGRES_DB", "PGDATABASE"],
    userEnv: ["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"],
    passwordEnv: ["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"],
  });
  return defaultPool;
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
    else if (v && typeof v === "object") out[k] = sanitizeProbeJson(v);
  }
  return out;
}

function actorFrom(req: IdentityRequest): TokenActor {
  return {
    userId: req.identity?.user_id ?? null,
    email: req.identity?.email ?? null,
    role: req.identity?.role ?? "member",
  };
}

const HOST_LIMIT_BY_PLAN: Record<string, number> = { starter: 1, pro: 10, enterprise: 100 };

async function checkHostPlanLimit(client: Client, tenantId: string): Promise<boolean> {
  const r = await client.query<{ plan: string | null }>("SELECT plan FROM public.tenants WHERE id = $1::uuid LIMIT 1", [tenantId]);
  const limit = HOST_LIMIT_BY_PLAN[String(r.rows[0]?.plan || "starter")] ?? 1;
  const count = await client.query<{ n: string }>(
    "SELECT count(*)::text AS n FROM public.tenant_hosts WHERE tenant_id = $1::uuid AND revoked_at IS NULL",
    [tenantId]
  );
  return Number(count.rows[0]?.n || "0") < limit;
}

async function resolveHostFromBearer(db: DbLike, req: Request): Promise<{ hostId: string; tenantId: string; hostUid: string } | null> {
  const token = parseBearer(req);
  if (!token.startsWith("sifi_host_")) return null;
  const tokenHash = sha256Hex(token);
  const r = await db.query<{ host_id: string; tenant_id: string; host_uid: string }>(
    "SELECT host_id, tenant_id, host_uid FROM public.resolve_tenant_host_by_secret($1)",
    [tokenHash]
  );
  const row = r.rows[0];
  if (!row) return null;
  return { hostId: String(row.host_id), tenantId: String(row.tenant_id), hostUid: String(row.host_uid) };
}

export function createAgentRouter(options: AgentRouterOptions = {}): Router {
  const db = options.pool ?? getPool();
  const requireAuth = options.identityMiddleware ?? requireIdentity;
  const router = Router();

  router.get("/api/agent/enrollment-tokens", requireAuth, asyncRoute(async (req: IdentityRequest, res) => {
    const tenantId = req.tenantId!;
    const actor = actorFrom(req);
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const r = await client.query<EnrollmentTokenRow>(
        `SELECT t.id, t.tenant_id, t.name, t.token_prefix, t.created_by_user_id,
                u.email AS created_by_email, t.created_by, t.created_at, t.last_used_at,
                t.expires_at, t.revoked_at, t.enrollment_count, t.used_at, t.reusable
         FROM public.agent_enrollment_tokens t
         LEFT JOIN public.tenant_users u ON u.id = t.created_by_user_id
         WHERE t.tenant_id = $1::uuid
         ORDER BY t.created_at DESC
         LIMIT 100`,
        [tenantId]
      );
      await client.query("COMMIT");
      return res.json({
        ok: true,
        role: actor.role,
        can_manage_all: isPrivilegedRole(actor.role),
        tokens: visibleTokens(actor, r.rows),
      });
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }));

  router.post("/api/agent/enrollment-tokens", requireAuth, asyncRoute(async (req: IdentityRequest, res) => {
    const tenantId = req.tenantId!;
    const actor = actorFrom(req);
    const parsed = parseCreateTokenInput(asObject(req.body));
    if ("error" in parsed) return res.status(400).json({ ok: false, error: parsed.error });
    const token = generateEnrollmentToken();
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const ins = await client.query<EnrollmentTokenRow>(
        `INSERT INTO public.agent_enrollment_tokens
           (tenant_id, name, token_prefix, token_hash, created_by_user_id, created_by, expires_at, reusable)
         VALUES ($1::uuid, $2, $3, $4, $5::uuid, $6, $7, true)
         RETURNING id, tenant_id, name, token_prefix, created_by_user_id, created_at, last_used_at,
                   expires_at, revoked_at, enrollment_count, used_at, reusable`,
        [tenantId, parsed.name, token.prefix, token.hash, actor.userId, actor.email, parsed.expiresAt]
      );
      const row = ins.rows[0];
      const auditable = { ...row, created_by_email: actor.email };
      await client.query(
        `INSERT INTO public.audit_logs (tenant_id, actor_type, actor_id, action, resource_type, resource_id, payload)
         VALUES ($1::uuid, 'user', $2, 'agent_enrollment_token_created', 'agent_enrollment_token', $3::uuid, $4::jsonb)`,
        [tenantId, actor.userId || actor.email || "unknown", row.id, JSON.stringify({ name: parsed.name, token_prefix: token.prefix, expires_at: parsed.expiresAt })]
      );
      await client.query("COMMIT");
      return res.status(201).json({
        ok: true,
        token: token.raw,
        token_prefix: token.prefix,
        token_masked: maskTokenPrefix(token.prefix),
        enroll_command: `sudo sifi-aws-agent enroll --server <NODE_BFF_ORIGIN> --token ${token.raw}`,
        enrollment_token: serializeEnrollmentToken(auditable),
        note: "Shown once. Revoking or expiring this key does not disconnect already-enrolled servers.",
      });
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }));

  router.patch("/api/agent/enrollment-tokens/:id", requireAuth, asyncRoute(async (req: IdentityRequest, res) => {
    const tenantId = req.tenantId!;
    const actor = actorFrom(req);
    const tokenId = asString(req.params?.id, 64);
    const name = asString(asObject(req.body).name, 120);
    if (!tokenId || !name) return res.status(400).json({ ok: false, error: "invalid_request" });
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const r = await client.query<EnrollmentTokenRow>(
        `SELECT t.id, t.tenant_id, t.name, t.token_prefix, t.created_by_user_id,
                u.email AS created_by_email, t.created_by, t.created_at, t.last_used_at,
                t.expires_at, t.revoked_at, t.enrollment_count, t.used_at, t.reusable
         FROM public.agent_enrollment_tokens t
         LEFT JOIN public.tenant_users u ON u.id = t.created_by_user_id
         WHERE t.id = $1::uuid AND t.tenant_id = $2::uuid
         FOR UPDATE OF t`,
        [tokenId, tenantId]
      );
      const row = r.rows[0];
      if (!row) return res.status(404).json({ ok: false, error: "token_not_found" });
      if (!canManageToken(actor, row)) {
        await client.query("ROLLBACK");
        return res.status(403).json({ ok: false, error: "forbidden" });
      }
      const upd = await client.query<EnrollmentTokenRow>(
        `UPDATE public.agent_enrollment_tokens SET name = $3
         WHERE id = $1::uuid AND tenant_id = $2::uuid
         RETURNING id, tenant_id, name, token_prefix, created_by_user_id, created_at, last_used_at,
                   expires_at, revoked_at, enrollment_count, used_at, reusable`,
        [tokenId, tenantId, name]
      );
      await client.query(
        `INSERT INTO public.audit_logs (tenant_id, actor_type, actor_id, action, resource_type, resource_id, payload)
         VALUES ($1::uuid, 'user', $2, 'agent_enrollment_token_renamed', 'agent_enrollment_token', $3::uuid, $4::jsonb)`,
        [tenantId, actor.userId || actor.email || "unknown", tokenId, JSON.stringify({ name, token_prefix: row.token_prefix })]
      );
      await client.query("COMMIT");
      return res.json({ ok: true, enrollment_token: serializeEnrollmentToken({ ...upd.rows[0], created_by_email: row.created_by_email }) });
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }));

  async function revokeToken(req: IdentityRequest, res: Response): Promise<unknown> {
    const tenantId = req.tenantId!;
    const actor = actorFrom(req);
    const tokenId = asString(req.params?.id, 64);
    if (!tokenId) return res.status(400).json({ ok: false, error: "invalid_request" });
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const r = await client.query<EnrollmentTokenRow>(
        `SELECT t.id, t.tenant_id, t.name, t.token_prefix, t.created_by_user_id,
                u.email AS created_by_email, t.created_by, t.created_at, t.last_used_at,
                t.expires_at, t.revoked_at, t.enrollment_count, t.used_at, t.reusable
         FROM public.agent_enrollment_tokens t
         LEFT JOIN public.tenant_users u ON u.id = t.created_by_user_id
         WHERE t.id = $1::uuid AND t.tenant_id = $2::uuid
         FOR UPDATE OF t`,
        [tokenId, tenantId]
      );
      const row = r.rows[0];
      if (!row) return res.status(404).json({ ok: false, error: "token_not_found" });
      if (!canManageToken(actor, row)) {
        await client.query("ROLLBACK");
        return res.status(403).json({ ok: false, error: "forbidden" });
      }
      const upd = await client.query<EnrollmentTokenRow>(
        `UPDATE public.agent_enrollment_tokens SET revoked_at = COALESCE(revoked_at, now())
         WHERE id = $1::uuid AND tenant_id = $2::uuid
         RETURNING id, tenant_id, name, token_prefix, created_by_user_id, created_at, last_used_at,
                   expires_at, revoked_at, enrollment_count, used_at, reusable`,
        [tokenId, tenantId]
      );
      await client.query(
        `INSERT INTO public.audit_logs (tenant_id, actor_type, actor_id, action, resource_type, resource_id, payload)
         VALUES ($1::uuid, 'user', $2, 'agent_enrollment_token_revoked', 'agent_enrollment_token', $3::uuid, $4::jsonb)`,
        [tenantId, actor.userId || actor.email || "unknown", tokenId, JSON.stringify({ name: row.name, token_prefix: row.token_prefix })]
      );
      await client.query("COMMIT");
      return res.json({
        ok: true,
        enrollment_token: serializeEnrollmentToken({ ...upd.rows[0], created_by_email: row.created_by_email }),
        note: "Already-enrolled servers remain connected via their own host credentials.",
      });
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  router.post("/api/agent/enrollment-tokens/:id/revoke", requireAuth, asyncRoute(revokeToken));
  router.delete("/api/agent/enrollment-tokens/:id", requireAuth, asyncRoute(revokeToken));

  router.get("/api/agent/auth-token", requireAuth, asyncRoute(async (req: IdentityRequest, res) => {
    const tenantId = req.tenantId!;
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const r = await client.query<EnrollmentTokenRow>(
        `SELECT id, tenant_id, name, token_prefix, created_by_user_id, created_at, last_used_at,
                expires_at, revoked_at, enrollment_count, used_at, reusable
         FROM public.agent_enrollment_tokens
         WHERE tenant_id = $1::uuid AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
         ORDER BY created_at DESC LIMIT 1`,
        [tenantId]
      );
      await client.query("COMMIT");
      const row = r.rows[0];
      if (!row) return res.json({ ok: true, status: "none", token_prefix: null, token_masked: null, created_at: null });
      return res.json({
        ok: true,
        status: "active",
        token_prefix: row.token_prefix,
        token_masked: maskTokenPrefix(row.token_prefix),
        created_at: row.created_at,
      });
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }));

  router.post("/api/agent/auth-token/regenerate", requireAuth, asyncRoute(async (req: IdentityRequest, res) => {
    const tenantId = req.tenantId!;
    const actor = actorFrom(req);
    const token = generateEnrollmentToken();
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const ins = await client.query<EnrollmentTokenRow>(
        `INSERT INTO public.agent_enrollment_tokens
           (tenant_id, name, token_prefix, token_hash, created_by_user_id, created_by, reusable)
         VALUES ($1::uuid, $2, $3, $4, $5::uuid, $6, true)
         RETURNING id, tenant_id, name, token_prefix, created_by_user_id, created_at, last_used_at,
                   expires_at, revoked_at, enrollment_count, used_at, reusable`,
        [tenantId, "Enrollment token", token.prefix, token.hash, actor.userId, actor.email]
      );
      await client.query(
        `INSERT INTO public.audit_logs (tenant_id, actor_type, actor_id, action, resource_type, resource_id, payload)
         VALUES ($1::uuid, 'user', $2, 'agent_enrollment_token_created', 'agent_enrollment_token', $3::uuid, $4::jsonb)`,
        [tenantId, actor.userId || actor.email || "unknown", ins.rows[0].id, JSON.stringify({ name: "Enrollment token", token_prefix: token.prefix })]
      );
      await client.query("COMMIT");
      return res.status(201).json({
        ok: true,
        status: "active",
        token: token.raw,
        token_prefix: token.prefix,
        token_masked: maskTokenPrefix(token.prefix),
        created_at: ins.rows[0].created_at,
        note: "Shown once. Existing enrollment tokens and already-enrolled servers remain active.",
      });
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }));

  router.post("/api/agent/tokens", requireAuth, asyncRoute(async (req: IdentityRequest, res) => {
    const tenantId = req.tenantId!;
    const actor = actorFrom(req);
    const label = asString(req.body?.label, 120);
    const ttlMinutesRaw = Number(req.body?.ttl_minutes ?? 30);
    const ttlMinutes = Number.isFinite(ttlMinutesRaw) ? Math.min(1440, Math.max(5, Math.trunc(ttlMinutesRaw))) : 30;
    const rawToken = `sifi_enroll_${crypto.randomBytes(24).toString("base64url")}`;
    const tokenHash = sha256Hex(rawToken);
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const ins = await client.query<{ id: string; expires_at: string; created_at: string }>(
        `INSERT INTO public.agent_enrollment_tokens (tenant_id, created_by_user_id, token_hash, name, expires_at)
         VALUES ($1::uuid, $2::uuid, $3, $4, now() + ($5::text || ' minutes')::interval)
         RETURNING id, expires_at, created_at`,
        [tenantId, actor.userId, tokenHash, label, String(ttlMinutes)]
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

  router.get("/api/agent/hosts", requireAuth, asyncRoute(async (req: IdentityRequest, res) => {
    const tenantId = req.tenantId!;
    const limitRaw = Number(req.query?.limit ?? 50);
    const limit = Number.isFinite(limitRaw) ? Math.min(200, Math.max(1, Math.trunc(limitRaw))) : 50;
    const client = await db.connect();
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

  router.post("/api/agent/enroll", async (req: Request, res: Response) => {
    const ip = getClientIp(req);
    try {
      pruneEnrollAttempts();
    } catch {
      // best-effort pruning; do not block enrollment
    }
    if (!checkEnrollRateLimit(ip)) {
      return res.status(429).json({ error: "rate_limited", message: "Too many enrollment attempts. Wait a minute and try again." });
    }

    const body = asObject(req.body);
    const rawToken = body.enrollment_token;
    const hostUid = asString(body.host_uid, 256);
    const hostname = asString(body.hostname, 256);
    const osName = asString(body.os_name, 128);
    const osVersion = asString(body.os_version, 256);
    const agentVersion = asString(body.agent_version, 64);
    const probeJson = sanitizeProbeJson(body.probe_json);

    if (typeof rawToken !== "string" || rawToken.trim().length === 0) {
      return res.status(400).json({ error: "invalid_token", message: "Auth token is required." });
    }
    const enrollmentToken = rawToken.trim();
    if (!hostUid) {
      return res.status(400).json({ error: "invalid_request", message: "host_uid is required." });
    }
    if (!MULTI_ENROLL_TOKEN_RE.test(enrollmentToken) && !LEGACY_ENROLL_TOKEN_RE.test(enrollmentToken)) {
      return res.status(401).json({ error: "invalid_token", message: "Auth token is invalid or revoked." });
    }

    const client = await db.connect();
    try {
      const tokenHash = sha256Hex(enrollmentToken);
      await client.query("BEGIN");

      let tenantId: string | null = null;
      let multiTokenId: string | null = null;
      let legacyTokenId: string | null = null;

      const resolved = await client.query<{ token_id: string; tenant_id: string; reusable: boolean }>(
        "SELECT token_id, tenant_id, reusable FROM public.resolve_agent_enrollment_token($1)",
        [tokenHash]
      );
      if (resolved.rows[0]) {
        tenantId = String(resolved.rows[0].tenant_id);
        if (resolved.rows[0].reusable) multiTokenId = String(resolved.rows[0].token_id);
      } else if (MULTI_ENROLL_TOKEN_RE.test(enrollmentToken)) {
        const legacy = await client.query<{ id: string; tenant_id: string; token_hash: string }>(
          `SELECT id, tenant_id, token_hash FROM public.tenant_auth_tokens
           WHERE token_hash = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
           LIMIT 1`,
          [tokenHash]
        );
        if (legacy.rows[0] && timingSafeEqualHex(legacy.rows[0].token_hash, tokenHash)) {
          tenantId = String(legacy.rows[0].tenant_id);
        }
      } else {
        const consumed = await client.query<{ token_id: string; tenant_id: string }>(
          "SELECT token_id, tenant_id FROM public.consume_agent_enrollment_token($1)",
          [tokenHash]
        );
        if (consumed.rows[0]) {
          tenantId = String(consumed.rows[0].tenant_id);
          legacyTokenId = String(consumed.rows[0].token_id);
        }
      }

      if (!tenantId) {
        await client.query("ROLLBACK");
        return res.status(401).json({ error: "invalid_token", message: "Auth token is invalid or revoked." });
      }
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);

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
      if (!existing.rows[0] && !(await checkHostPlanLimit(client, tenantId))) {
        await client.query("ROLLBACK");
        return res.status(403).json({ error: "plan_host_limit", message: "Host enrollment limit reached for your plan." });
      }

      const hostSecret = `sifi_host_${crypto.randomBytes(32).toString("base64url")}`;
      const hostSecretHash = sha256Hex(hostSecret);

      let hostId: string;
      if (existing.rows[0]?.id) {
        const upd = await client.query<{ id: string }>(
          `UPDATE public.tenant_hosts
           SET hostname = $3, os_name = $4, os_version = $5, agent_version = $6,
               host_secret_hash = $7, probe_json = $8::jsonb, last_probe_at = now(),
               last_heartbeat_at = now(), enrolled_at = now(), revoked_at = NULL, updated_at = now()
           WHERE id = $1::uuid AND tenant_id = $2::uuid
           RETURNING id`,
          [existing.rows[0].id, tenantId, hostname, osName, osVersion, agentVersion, hostSecretHash, JSON.stringify(probeJson)]
        );
        hostId = String(upd.rows[0].id);
      } else {
        const ins = await client.query<{ id: string }>(
          `INSERT INTO public.tenant_hosts
             (tenant_id, host_uid, hostname, os_name, os_version, agent_version, host_secret_hash, probe_json,
              last_probe_at, last_heartbeat_at)
           VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8::jsonb, now(), now())
           RETURNING id`,
          [tenantId, hostUid, hostname, osName, osVersion, agentVersion, hostSecretHash, JSON.stringify(probeJson)]
        );
        hostId = String(ins.rows[0].id);
      }

      if (multiTokenId) {
        await client.query(
          `UPDATE public.agent_enrollment_tokens
           SET last_used_at = now(), enrollment_count = enrollment_count + 1
           WHERE id = $1::uuid AND tenant_id = $2::uuid`,
          [multiTokenId, tenantId]
        );
      } else if (legacyTokenId) {
        await client.query(
          "UPDATE public.agent_enrollment_tokens SET used_by_host_id = $2::uuid, last_used_at = now() WHERE id = $1::uuid",
          [legacyTokenId, hostId]
        );
      } else {
        await client.query(
          "UPDATE public.tenant_auth_tokens SET last_used_at = now() WHERE tenant_id = $1::uuid AND token_hash = $2",
          [tenantId, tokenHash]
        );
      }

      await client.query("COMMIT");
      return res.status(201).json({
        ok: true,
        tenant_id: tenantId,
        host_id: hostId,
        host_uid: hostUid,
        host_secret: hostSecret,
        credential_path_hint: "/etc/sifi-agent/agent.env",
        probe_path_hint: "/var/lib/sifi-agent/probe.json",
      });
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      console.error("[agent] enroll failed", redactLogText(err));
      if (!res.headersSent) {
        return res.status(500).json({ error: "internal_error", message: "Enrollment failed. Please try again." });
      }
      return;
    } finally {
      client.release();
    }
  });

  router.post("/api/agent/heartbeat", asyncRoute(async (req: Request, res) => {
    const host = await resolveHostFromBearer(db, req);
    if (!host) return res.status(401).json({ ok: false, error: "invalid_host_secret" });
    const agentVersion = asString(req.body?.agent_version, 64);
    const hostname = asString(req.body?.hostname, 256);
    const client = await db.connect();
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

  router.post("/api/agent/probe", asyncRoute(async (req: Request, res) => {
    const host = await resolveHostFromBearer(db, req);
    if (!host) return res.status(401).json({ ok: false, error: "invalid_host_secret" });
    const probeJson = sanitizeProbeJson(req.body?.probe_json);
    const agentVersion = asString(req.body?.agent_version, 64);
    const hostname = asString(req.body?.hostname, 256);
    const osName = asString(req.body?.os_name, 128);
    const osVersion = asString(req.body?.os_version, 256);
    if (Object.keys(probeJson).length === 0) {
      return res.status(400).json({ ok: false, error: "invalid_probe_json" });
    }
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [host.tenantId]);
      const r = await client.query<{ id: string }>(
        `UPDATE public.tenant_hosts
         SET probe_json = $2::jsonb, last_probe_at = now(), last_heartbeat_at = now(), updated_at = now(),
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

  return router;
}

let defaultRouter: Router | null = null;
export function getAgentRouter(): Router {
  if (!defaultRouter) defaultRouter = createAgentRouter();
  return defaultRouter;
}
