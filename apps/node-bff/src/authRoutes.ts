import crypto from "node:crypto";
import { Router } from "express";
import { Pool } from "pg";
import { signTenantSession } from "./tenantAuth.js";
import { enforceAuthRateLimit } from "./enterpriseAuth.js";
import { createPgPool } from "./dbConfig.js";

const PLAN_CAPS: Record<"starter" | "growth" | "scale", number> = {
  starter: 1,
  growth: 3,
  scale: 5,
};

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
  const planCode = (String(req.body?.plan_code || "starter") as "starter" | "growth" | "scale");

  if (!email.includes("@") || password.length < 10) {
    return res.status(400).json({ ok: false, error: "invalid_request" });
  }
  const safePlan: "starter" | "growth" | "scale" = planCode in PLAN_CAPS ? planCode : "starter";
  const maxChannels = PLAN_CAPS[safePlan];

  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    const existing = await client.query("SELECT id FROM public.tenant_users WHERE lower(email) = $1", [email]);
    if ((existing.rowCount ?? 0) > 0) {
      await client.query("ROLLBACK");
      // Blind response: do not confirm whether the account already exists
      return res.status(409).json({ ok: false, error: "registration_unavailable" });
    }

    const tenantId = crypto.randomUUID();
    const passwordHash = hashPassword(password);

    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    // Persist tenant row when tenants table exists (some deployments rely on it); ignore if schema differs.
    await client.query(
      `INSERT INTO public.tenants (id, name, plan, status)
       VALUES ($1::uuid, $2, $3, 'active')
       ON CONFLICT (id) DO NOTHING`,
      [tenantId, email.split("@")[0].slice(0, 64) || "workspace", safePlan === "starter" ? "starter" : "pro"]
    ).catch(() => undefined);
    await client.query(
      `INSERT INTO public.tenant_subscriptions (tenant_id, plan_code, status, max_channels)
       VALUES ($1::uuid, $2, 'trialing', $3)
       ON CONFLICT (tenant_id) DO NOTHING`,
      [tenantId, safePlan, maxChannels]
    );
    const userRes = await client.query<{ id: string; email: string; role: string }>(
      `INSERT INTO public.tenant_users (tenant_id, email, password_hash, role)
       VALUES ($1::uuid, $2, $3, 'owner')
       RETURNING id, email, role`,
      [tenantId, email, passwordHash]
    );
    await client.query("COMMIT");

    const user = userRes.rows[0];
    if (!user) {
      console.error("[auth] register failed: missing user row after insert");
      return res.status(500).json({ ok: false, error: "registration_failed", message: "Account creation failed. Please try again." });
    }
    const token = signTenantSession(tenantId);
    return res.status(201).json({ ok: true, token, tenant_id: tenantId, user: { id: user.id, email: user.email, role: user.role } });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    const pg = err as { code?: string; constraint?: string; detail?: string; message?: string };
    const code = typeof pg.code === "string" ? pg.code : undefined;
    const constraint = typeof pg.constraint === "string" ? pg.constraint : undefined;
    const detail = typeof pg.detail === "string" ? pg.detail : undefined;
    console.error("[auth] register failed", { code, constraint, detail: detail ? "[redacted]" : undefined, message: pg.message || "unknown_error" });
    if (code === "23505") {
      // Unique violation: only treat email uniqueness as duplicate-email response.
      if (constraint === "tenant_users_email_key" || (detail || "").includes("(email)=")) {
        return res.status(409).json({ ok: false, error: "registration_unavailable", message: "Account could not be created. Use a different email or sign in." });
      }
      return res.status(409).json({ ok: false, error: "registration_conflict", message: "Account creation conflicted with existing data. Please try again." });
    }
    if (code === "23514" || code === "23502" || code === "22P02") {
      return res.status(400).json({ ok: false, error: "invalid_request", message: "Registration request was rejected by the database schema." });
    }
    if (code === "42P01" || code === "42703") {
      return res.status(503).json({ ok: false, error: "registration_schema_error", message: "Registration is unavailable because the server database schema is incomplete." });
    }
    if (code === "42501") {
      return res.status(503).json({ ok: false, error: "registration_permission_error", message: "Registration is unavailable due to a server database permission error." });
    }
    if (code === "28P01" || code === "3D000" || code === "28000") {
      return res.status(503).json({ ok: false, error: "registration_db_auth_error", message: "Registration is unavailable due to a server database configuration error." });
    }
    if (code === "ECONNREFUSED" || code === "ENOTFOUND" || code === "ETIMEDOUT" || code === "57P01" || code === "57P03") {
      return res.status(503).json({ ok: false, error: "registration_db_unavailable", message: "Registration is temporarily unavailable because the database is unreachable." });
    }
    return res.status(500).json({ ok: false, error: "registration_failed", message: "Account could not be created due to a server error." });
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
    const result = await client.query<{ tenant_id: string; password_hash: string }>(
      "SELECT tenant_id, password_hash FROM public.tenant_users WHERE lower(email) = $1 LIMIT 1",
      [email]
    );
    const row = result.rows[0];
    const valid = row ? verifyPassword(password, row.password_hash) : verifyPassword(password, DUMMY_HASH);
    if (!row || !valid) {
      return res.status(401).json({ ok: false, error: "invalid_credentials" });
    }
    const token = signTenantSession(row.tenant_id);
    return res.json({ ok: true, token, tenant_id: row.tenant_id });
  } catch {
    return res.status(401).json({ ok: false, error: "invalid_credentials" });
  } finally {
    client.release();
  }
});

authRouter.post("/api/auth/logout", async (_req, res) => {
  // Session tokens are stateless signed bearer tokens (no server-side session store).
  // Client must discard token; this endpoint makes logout explicit and auditable.
  return res.json({ ok: true, revoked: false, stateless: true });
});
