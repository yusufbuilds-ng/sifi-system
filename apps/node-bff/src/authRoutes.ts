import {enforceSource} from "./accessPolicy.js";
import crypto from "node:crypto";
import { Router } from "express";
import { Pool } from "pg";
import { issueSession, verifyTenantSession } from "./tenantAuth.js";
import { enforceAuthRateLimit } from "./enterpriseAuth.js";
import { createPgPool } from "./dbConfig.js";
import { safeErrorResponse } from "./httpSecurity.js";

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

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, stored: string): boolean {
  const [salt, keyHex] = stored.split(":");
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(keyHex, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

// Constant-time dummy work on unknown email so timing doesn't leak existence
const DUMMY_HASH = hashPassword("sifi-dummy-timing-guard");

export const authRouter = Router();

authRouter.post("/api/auth/register", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (!(await enforceAuthRateLimit(req, res, email))) return;
  const password = String(req.body?.password || "");
  const invite = req.body?.invite;
  if (!email.includes("@") || password.length < 10 || typeof invite !== "string" || invite.length < 32 || invite.length > 256)
    return res.status(400).json({error:"invalid_request"});
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    const result = await client.query("SELECT * FROM public.accept_beta_invite($1,$2,$3)",
      [crypto.createHash("sha256").update(invite).digest("hex"),email,hashPassword(password)]);
    const user = result.rows[0];
    if (!user) {
      await client.query("ROLLBACK");
      return res.status(403).json({error:"registration_unavailable"});
    }
    const tenantId = user.tenant_id;
    const token = await issueSession(client,tenantId,user.id);
    res.locals.tenantId = tenantId; res.locals.userId = user.id;
    await client.query("COMMIT");
    return res.status(201).json({ ok: true, token, tenant_id: tenantId, user: { id: user.id, email: user.email, role: user.role } });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    const pg = err as { code?: string };
    if (pg.code === "23505") {
      return res.status(409).json({ ok: false, error: "registration_unavailable", message: "Account could not be created. Use a different email or sign in." });
    }
    safeErrorResponse(res, 500, "registration_failed", err);
  } finally {
    client.release();
  }
});

authRouter.post("/api/auth/login", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (!(await enforceAuthRateLimit(req, res, email))) return;
  const password = String(req.body?.password || "");
  if (!email || !password) {
    return res.status(401).json({ ok: false, error: "invalid_credentials" });
  }

  const client = await getPool().connect();
  try {
    const result = await client.query<{ tenant_id: string; id: string; password_hash: string }>(
      "SELECT * FROM public.beta_login($1)",
      [email]
    );
    const row = result.rows[0];
    const valid = row ? verifyPassword(password, row.password_hash) : verifyPassword(password, DUMMY_HASH);
    if (!row || !valid) {
      return res.status(401).json({ ok: false, error: "invalid_credentials" });
    }
    const role = await client.query("SELECT public.beta_login_role($1,$2) AS role",[row.tenant_id,row.id]);
    res.locals.tenantId = row.tenant_id;
    res.locals.userId = row.id;
    if (!role.rows[0]?.role) return res.sendStatus(401);
    if (!(await enforceSource(req,res,role.rows[0].role))) return;
    const token = await issueSession(client,row.tenant_id,row.id);
    res.locals.tenantId = row.tenant_id; res.locals.userId = row.id;
    return res.json({ ok: true, token, tenant_id: row.tenant_id });
  } catch {
    return res.status(401).json({ ok: false, error: "invalid_credentials" });
  } finally {
    client.release();
  }
});

authRouter.post("/api/auth/logout", async (req, res) => {
  try {
    const session = verifyTenantSession((req.header("authorization") || "").replace(/^Bearer /,""));
    if (!session) return res.status(401).json({error:"invalid_session"});
    res.locals.tenantId = session.tenantId; res.locals.userId = session.userId;
    await getPool().query("UPDATE public.user_sessions SET revoked_at=now() WHERE id=$1 AND tenant_id=$2 AND user_id=$3",
      [session.sessionId,session.tenantId,session.userId]);
    return res.json({ok:true,revoked:true});
  } catch { return res.status(503).json({error:"logout_unavailable"}); }
});
