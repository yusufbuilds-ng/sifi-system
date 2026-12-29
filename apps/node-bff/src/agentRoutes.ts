import {hostReading, redactContextText} from "./operator.js";
import { requireAdmin } from "./rbac.js";
import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import { requireIdentity, type IdentityRequest } from "./identityAuth.js";
import { createPgPool } from "./dbConfig.js";
import { redactLogText } from "./logRedact.js";
import { safeErrorResponse } from "./httpSecurity.js";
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
      if (!res.headersSent) safeErrorResponse(res, 500, "internal_error", err);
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

async function syncHostServiceState(client: Client, tenantId: string, hostId: string, probeJson: Record<string, unknown>) {
  const systemd = asObject(probeJson.systemd);
  const units = Array.isArray(systemd.allowlisted_units) ? systemd.allowlisted_units : [];
  const states = units.map((entry) => {
    const row = asObject(entry);
    const unit = asString(row.unit, 128);
    const state = asString(row.active ?? row.state, 32)?.toLowerCase();
    return unit && state && ["active", "running", "inactive", "failed", "exited", "unknown"].includes(state) ? {unit, state} : null;
  }).filter((entry): entry is {unit:string;state:string} => Boolean(entry));
  await client.query("DELETE FROM public.host_service_state WHERE tenant_id = $1::uuid AND host_id = $2::uuid", [tenantId, hostId]);
  if (states.length) {
    await client.query(
      `INSERT INTO public.host_service_state (tenant_id, host_id, unit, state, observed_at)
       SELECT $1::uuid, $2::uuid, x.unit, x.state, now()
       FROM jsonb_to_recordset($3::jsonb) AS x(unit text, state text)`,
      [tenantId, hostId, JSON.stringify(states)]
    );
  }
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

function redactProbeString(value: string, limit = 2000): string {
  return redactContextText(value,limit);
}

function sanitizeProbeJson(input: unknown, depth = 0): Record<string, unknown> {
  if (depth >= 6) return {};
  const src = asObject(input);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(src).slice(0, 100)) {
    if (/secret|token|password|api[_-]?key|private|env|enrollment_token|cookie|authorization|credential|allow_?list(?!ed_units$)|whitelist/i.test(k)) continue;
    if (typeof v === "string") out[k] = redactProbeString(v);
    else if (typeof v === "number" || typeof v === "boolean" || v === null) out[k] = v;
    else if (Array.isArray(v)) {
      out[k] = v.slice(0, 200).map((x) =>
        typeof x === "string" ? redactProbeString(x, 500) : x && typeof x === "object" ? sanitizeProbeJson(x, depth + 1) : x
      );
    } else if (v && typeof v === "object") out[k] = sanitizeProbeJson(v, depth + 1);
  }
  return out;
}

function resolveEnrollOrigin(req: Request): string {
  const configured = (process.env.NODE_BFF_ORIGIN || process.env.SIFI_PUBLIC_API_ORIGIN || "").trim().replace(/\/+$/, "");
  if (configured) return configured;
  const host = String(req.header("x-forwarded-host") || req.header("host") || "").split(",")[0].trim();
  if (host && !host.includes("netlify.app") && !host.includes("vercel.app")) {
    const proto = String(req.header("x-forwarded-proto") || "").split(",")[0].trim() || req.protocol || "https";
    return `${proto}://${host}`;
  }
  return "";
}

function buildEnrollCommand(req: Request): string | undefined {
  const origin = resolveEnrollOrigin(req);
  return origin ? `sudo sifi-agent enroll --server ${origin}` : undefined;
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

interface HostLease {
  hostId: string;
  tenantId: string;
  hostUid: string;
}

type LeaseResolution =
  | { ok: true; host: HostLease }
  | { ok: false; status: number; body: Record<string, unknown> };

const hostStreams = new Map<string, Set<Response>>();

function registerHostStream(hostId: string, res: Response): () => void {
  let set = hostStreams.get(hostId);
  if (!set) {
    set = new Set();
    hostStreams.set(hostId, set);
  }
  set.add(res);
  return () => {
    const cur = hostStreams.get(hostId);
    if (!cur) return;
    cur.delete(res);
    if (cur.size === 0) hostStreams.delete(hostId);
  };
}

function disconnectHostStreams(hostIds: string[]): number {
  const unique = [...new Set(hostIds.filter(Boolean))];
  let closed = 0;
  for (const hostId of unique) {
    const set = hostStreams.get(hostId);
    if (!set) continue;
    hostStreams.delete(hostId);
    for (const res of set) {
      try {
        if (!res.writableEnded) {
          res.write(`event: revoked\ndata: ${JSON.stringify({ host_id: hostId })}\n\n`);
          res.end();
          closed += 1;
        }
      } catch {
        // stream already closed by client/transport
      }
    }
  }
  return closed;
}

async function expireHostLeases(db: DbLike, reason = "enrollment_key_expired"): Promise<string[]> {
  try {
    const r = await db.query<{ host_id: string }>("SELECT host_id FROM public.expire_hosts_for_enrollment_keys()");
    const ids = r.rows.map((row) => String(row.host_id));
    if (ids.length > 0) disconnectHostStreams(ids);
    return ids;
  } catch (err) {
    console.warn("[agent] expiry sweep failed", redactLogText(err));
    return [];
  }
}

async function sweepExpiredKeys(db: DbLike): Promise<void> {
  await expireHostLeases(db);
}

export function startExpirySweeper(db: DbLike = getPool(), intervalMs = 60_000): () => void {
  const timer = setInterval(() => {
    void expireHostLeases(db);
  }, intervalMs);
  if (typeof timer.unref === "function") timer.unref();
  return () => clearInterval(timer);
}

async function resolveHostLease(db: DbLike, req: Request): Promise<LeaseResolution> {
  const token = parseBearer(req);
  if (!token.startsWith("sifi_host_")) {
    return { ok: false, status: 401, body: { ok: false, error: "invalid_host_secret", message: "Invalid host lease." } };
  }
  await sweepExpiredKeys(db);
  const tokenHash = sha256Hex(token);
  const r = await db.query<{
    host_id: string;
    tenant_id: string;
    host_uid: string;
    active: boolean;
    revoked_at: string | null;
    revocation_reason: string | null;
    key_revoked: boolean;
    key_expired: boolean;
  }>(
    `SELECT host_id, tenant_id, host_uid, active, revoked_at, revocation_reason, key_revoked, key_expired
     FROM public.resolve_tenant_host_lease($1)`,
    [tokenHash]
  );
  const row = r.rows[0];
  if (!row) {
    return { ok: false, status: 401, body: { ok: false, error: "invalid_host_secret", message: "Invalid host lease." } };
  }
  if (row.active === false) {
    const error = row.key_expired || row.revocation_reason === "enrollment_key_expired" ? "host_expired" : "host_revoked";
    return {
      ok: false,
      status: 401,
      body: {
        ok: false,
        error,
        message: "Host lease disconnected. Re-enroll with an active enrollment key.",
      },
    };
  }
  return {
    ok: true,
    host: { hostId: String(row.host_id), tenantId: String(row.tenant_id), hostUid: String(row.host_uid) },
  };
}

export function createAgentRouter(options: AgentRouterOptions = {}): Router {
  const db = options.pool ?? getPool();
  const requireAuth = options.identityMiddleware ?? requireIdentity;
  const router = Router();

  router.get("/api/agent/enrollment-tokens", requireAuth, requireAdmin, asyncRoute(async (req: IdentityRequest, res) => {
    const tenantId = req.tenantId!;
    const actor = actorFrom(req);
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const r = await client.query<EnrollmentTokenRow>(
        `SELECT t.id, t.tenant_id, t.name, t.token_prefix, t.created_by_user_id,
                u.email AS created_by_email, t.created_by, t.created_at, t.last_used_at,
                t.expires_at, t.revoked_at, t.enrollment_count, t.used_at, t.reusable,
                (SELECT count(*)::int FROM public.tenant_hosts h
                  WHERE h.tenant_id = t.tenant_id AND h.enrollment_key_id = t.id AND h.revoked_at IS NULL) AS connected_hosts
         FROM public.agent_enrollment_tokens t
         LEFT JOIN public.tenant_users u ON u.id = t.created_by_user_id AND u.tenant_id = t.tenant_id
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

  router.post("/api/agent/enrollment-tokens", requireAuth, requireAdmin, asyncRoute(async (req: IdentityRequest, res) => {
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
      const enrollCommand = buildEnrollCommand(req);
      return res.status(201).json({
        ok: true,
        token: token.raw,
        token_prefix: token.prefix,
        token_masked: maskTokenPrefix(token.prefix),
        ...(enrollCommand ? { enroll_command: enrollCommand } : {}),
        enrollment_token: serializeEnrollmentToken(auditable),
        note: "Shown once. Revoking or expiring this key immediately invalidates it and disconnects all servers enrolled under it.",
      });
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }));

  router.patch("/api/agent/enrollment-tokens/:id", requireAuth, requireAdmin, asyncRoute(async (req: IdentityRequest, res) => {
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
         LEFT JOIN public.tenant_users u ON u.id = t.created_by_user_id AND u.tenant_id = t.tenant_id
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
         LEFT JOIN public.tenant_users u ON u.id = t.created_by_user_id AND u.tenant_id = t.tenant_id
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
      const linkedHosts = await client.query<{ id: string; host_uid: string }>(
        `SELECT id, host_uid FROM public.tenant_hosts
         WHERE tenant_id = $1::uuid AND enrollment_key_id = $2::uuid AND revoked_at IS NULL`,
        [tenantId, tokenId]
      );
      const upd = await client.query<EnrollmentTokenRow>(
        `UPDATE public.agent_enrollment_tokens SET revoked_at = COALESCE(revoked_at, now())
         WHERE id = $1::uuid AND tenant_id = $2::uuid
         RETURNING id, tenant_id, name, token_prefix, created_by_user_id, created_at, last_used_at,
                   expires_at, revoked_at, enrollment_count, used_at, reusable`,
        [tokenId, tenantId]
      );
      const disconnect = await client.query<{ disconnected_hosts: number }>(
        "SELECT public.revoke_hosts_for_enrollment_key($1::uuid, 'enrollment_key_revoked') AS disconnected_hosts",
        [tokenId]
      );
      const disconnectedHostCount = Number(disconnect.rows[0]?.disconnected_hosts ?? linkedHosts.rows.length);
      const disconnectedHostIds = linkedHosts.rows.map((h) => String(h.id));
      await client.query(
        `INSERT INTO public.audit_logs (tenant_id, actor_type, actor_id, action, resource_type, resource_id, payload)
         VALUES ($1::uuid, 'user', $2, 'agent_enrollment_token_revoked', 'agent_enrollment_token', $3::uuid, $4::jsonb)`,
        [tenantId, actor.userId || actor.email || "unknown", tokenId, JSON.stringify({
          name: row.name,
          token_prefix: row.token_prefix,
          disconnected_hosts: disconnectedHostCount,
          disconnected_host_ids: disconnectedHostIds,
        })]
      );
      for (const hostId of disconnectedHostIds) {
        await client.query(
          `INSERT INTO public.audit_logs (tenant_id, actor_type, actor_id, action, resource_type, resource_id, payload)
           VALUES ($1::uuid, 'user', $2, 'agent_host_disconnected', 'tenant_host', $3::uuid, $4::jsonb)`,
          [tenantId, actor.userId || actor.email || "unknown", hostId, JSON.stringify({
            enrollment_key_id: tokenId,
            reason: "enrollment_key_revoked",
          })]
        );
      }
      await client.query("COMMIT");
      const closedStreams = disconnectHostStreams(disconnectedHostIds);
      return res.json({
        ok: true,
        enrollment_token: serializeEnrollmentToken({ ...upd.rows[0], created_by_email: row.created_by_email }),
        disconnected_hosts: disconnectedHostCount,
        disconnected_host_ids: disconnectedHostIds,
        closed_streams: closedStreams,
        note: "Key revoked immediately. All servers enrolled under this key are disconnected and must re-enroll.",
      });
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  router.post("/api/agent/enrollment-tokens/:id/revoke", requireAuth, requireAdmin, asyncRoute(revokeToken));
  router.delete("/api/agent/enrollment-tokens/:id", requireAuth, requireAdmin, asyncRoute(revokeToken));

  router.get("/api/agent/auth-token", requireAuth, requireAdmin, asyncRoute(async (req: IdentityRequest, res) => {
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

  router.post("/api/agent/auth-token/regenerate", requireAuth, requireAdmin, asyncRoute(async (req: IdentityRequest, res) => {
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
      const enrollCommand = buildEnrollCommand(req);
      return res.status(201).json({
        ok: true,
        status: "active",
        token: token.raw,
        token_prefix: token.prefix,
        token_masked: maskTokenPrefix(token.prefix),
        created_at: ins.rows[0].created_at,
        ...(enrollCommand ? { enroll_command: enrollCommand } : {}),
        note: "Shown once. Existing enrollment tokens and their enrolled servers remain active until revoked or expired.",
      });
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }));

  router.post("/api/agent/tokens", requireAuth, requireAdmin, asyncRoute(async (req: IdentityRequest, res) => {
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

  router.get("/api/agent/hosts", requireAuth, requireAdmin, asyncRoute(async (req: IdentityRequest, res) => {
    const tenantId = req.tenantId!;
    const limitRaw = Number(req.query?.limit ?? 50);
    const limit = Number.isFinite(limitRaw) ? Math.min(200, Math.max(1, Math.trunc(limitRaw))) : 50;
    await sweepExpiredKeys(db);
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const r = await client.query(
        `SELECT h.hostname, h.os_name, h.os_version, h.probe_json,
                h.last_heartbeat_at, h.last_probe_at, w.codes, w.checked_at, w.changed_at,
                COALESCE(ss.states, '[]'::jsonb) AS service_states
         FROM public.tenant_hosts h
         LEFT JOIN public.host_watch w ON (w.tenant_id,w.host_id)=(h.tenant_id,h.id)
         LEFT JOIN (
           SELECT tenant_id, host_id, jsonb_agg(jsonb_build_object('unit', unit, 'state', state) ORDER BY unit) AS states
           FROM public.host_service_state GROUP BY tenant_id, host_id
         ) ss ON (ss.tenant_id, ss.host_id)=(h.tenant_id,h.id)
         WHERE h.tenant_id = $1::uuid AND h.revoked_at IS NULL
         ORDER BY cardinality(w.codes) DESC NULLS LAST, h.hostname, h.id
         LIMIT $2`,
        [tenantId, limit]
      );
      await client.query("COMMIT");
      return res.json({ ok: true, hosts: r.rows.map(hostReading) });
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
      return res.status(401).json({ error: "invalid_token", message: "Invalid token." });
    }
    const enrollmentToken = rawToken.trim();
    if (!hostUid) {
      return res.status(400).json({ error: "invalid_request", message: "host_uid is required." });
    }
    if (!MULTI_ENROLL_TOKEN_RE.test(enrollmentToken) && !LEGACY_ENROLL_TOKEN_RE.test(enrollmentToken)) {
      return res.status(401).json({ error: "invalid_token", message: "Invalid token." });
    }

    await sweepExpiredKeys(db);
    const client = await db.connect();
    try {
      const tokenHash = sha256Hex(enrollmentToken);
      await client.query("BEGIN");

      let tenantId: string | null = null;
      let multiTokenId: string | null = null;
      let legacyTokenId: string | null = null;

      const inspected = await client.query<{ token_id: string; tenant_id: string; revoked_at: string | null; expires_at: string | null; reusable: boolean }>(
        "SELECT token_id, tenant_id, revoked_at, expires_at, reusable FROM public.inspect_agent_enrollment_token($1)",
        [tokenHash]
      );
      const state = inspected.rows[0];
      if (state?.revoked_at) {
        await client.query("ROLLBACK");
        return res.status(401).json({ error: "invalid_token", message: "Invalid token." });
      }
      if (state?.expires_at && new Date(state.expires_at).getTime() <= Date.now()) {
        await client.query("ROLLBACK");
        return res.status(401).json({ error: "invalid_token", message: "Invalid token." });
      }

      const resolved = await client.query<{ token_id: string; tenant_id: string; reusable: boolean }>(
        "SELECT token_id, tenant_id, reusable FROM public.resolve_agent_enrollment_token($1)",
        [tokenHash]
      );
      if (resolved.rows[0]) {
        tenantId = String(resolved.rows[0].tenant_id);
        if (resolved.rows[0].reusable) multiTokenId = String(resolved.rows[0].token_id);
      } else if (!MULTI_ENROLL_TOKEN_RE.test(enrollmentToken)) {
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
        return res.status(401).json({ error: "invalid_token", message: "Invalid token." });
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
        return res.status(403).json({ error: "invalid_token", message: "Invalid token." });
      }

      const hostSecret = `sifi_host_${crypto.randomBytes(32).toString("base64url")}`;
      const hostSecretHash = sha256Hex(hostSecret);
      const enrollmentKeyId = multiTokenId || legacyTokenId || null;

      let hostId: string;
      if (existing.rows[0]?.id) {
        const upd = await client.query<{ id: string }>(
          `UPDATE public.tenant_hosts
           SET hostname = $3, os_name = $4, os_version = $5, agent_version = $6,
               host_secret_hash = $7, probe_json = $8::jsonb, enrollment_key_id = $9::uuid,
               revocation_reason = NULL, last_probe_at = now(),
               last_heartbeat_at = now(), enrolled_at = now(), revoked_at = NULL, updated_at = now()
           WHERE id = $1::uuid AND tenant_id = $2::uuid
           RETURNING id`,
          [existing.rows[0].id, tenantId, hostname, osName, osVersion, agentVersion, hostSecretHash, JSON.stringify(probeJson), enrollmentKeyId]
        );
        hostId = String(upd.rows[0].id);
      } else {
        const ins = await client.query<{ id: string }>(
          `INSERT INTO public.tenant_hosts
             (tenant_id, host_uid, hostname, os_name, os_version, agent_version, host_secret_hash, probe_json,
              enrollment_key_id, last_probe_at, last_heartbeat_at)
           VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::uuid, now(), now())
           RETURNING id`,
          [tenantId, hostUid, hostname, osName, osVersion, agentVersion, hostSecretHash, JSON.stringify(probeJson), enrollmentKeyId]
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
      }

      await syncHostServiceState(client, tenantId, hostId, probeJson);

      await client.query("COMMIT");
      return res.status(201).json({
        ok: true,
        tenant_id: tenantId,
        host_id: hostId,
        host_uid: hostUid,
        host_secret: hostSecret,
        enrollment_key_id: enrollmentKeyId,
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

  router.get("/api/agent/lease", asyncRoute(async (req: Request, res) => {
    const auth = await resolveHostLease(db, req);
    if (!auth.ok) return res.status(auth.status).json(auth.body);
    return res.json({ ok: true, host_id: auth.host.hostId, tenant_id: auth.host.tenantId, host_uid: auth.host.hostUid });
  }));

  router.get("/api/agent/stream", asyncRoute(async (req: Request, res) => {
    const auth = await resolveHostLease(db, req);
    if (!auth.ok) return res.status(auth.status).json(auth.body);
    const host = auth.host;
    res.status(200);
    res.set({
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    res.flushHeaders?.();
    res.write(`event: connected\ndata: ${JSON.stringify({ host_id: host.hostId, tenant_id: host.tenantId })}\n\n`);
    const unregister = registerHostStream(host.hostId, res);
    const keepAlive = setInterval(() => {
      try {
        if (!res.writableEnded) res.write(": keepalive\n\n");
      } catch {
        clearInterval(keepAlive);
        unregister();
      }
    }, 25_000);
    if (typeof keepAlive.unref === "function") keepAlive.unref();
    req.on("close", () => {
      clearInterval(keepAlive);
      unregister();
    });
  }));

  router.post("/api/agent/heartbeat", asyncRoute(async (req: Request, res) => {
    const auth = await resolveHostLease(db, req);
    if (!auth.ok) return res.status(auth.status).json(auth.body);
    const host = auth.host;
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
    const auth = await resolveHostLease(db, req);
    if (!auth.ok) return res.status(auth.status).json(auth.body);
    const host = auth.host;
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
      await syncHostServiceState(client, host.tenantId, host.hostId, probeJson);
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
