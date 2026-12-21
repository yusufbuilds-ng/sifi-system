import crypto from "node:crypto";
import { Router } from "express";
import { Pool } from "pg";
import { signTenantSession } from "./tenantAuth.js";
import { enforceAuthRateLimit } from "./enterpriseAuth.js";
import { bootstrapEnabled } from "./authMode.js";

const PLAN_CAPS: Record<"starter" | "growth" | "scale", number> = {
  starter: 1,
  growth: 3,
  scale: 5,
};

let pool: Pool | null = null;
function getPool(): Pool {
  if (pool) return pool;
  pool = process.env.DATABASE_URL
    ? new Pool({ connectionString: process.env.DATABASE_URL, max: 4 })
    : new Pool({
        host: process.env.POSTGRES_HOST || "postgres",
        port: Number(process.env.POSTGRES_PORT || "5432"),
        database: process.env.POSTGRES_DB || "sifi",
        user: process.env.SIFI_INGRESS_DB_USER || process.env.POSTGRES_USER || "postgres",
        password: process.env.SIFI_INGRESS_DB_PASSWORD || process.env.POSTGRES_PASSWORD,
        max: 4,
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
  if (!bootstrapEnabled()) {
    return res.status(403).json({ ok: false, error: "password_auth_disabled" });
  }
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
    if (existing.rowCount) {
      await client.query("ROLLBACK");
      // Blind response: do not confirm whether the account already exists
      return res.status(409).json({ ok: false, error: "registration_unavailable" });
    }

    const tenantId = crypto.randomUUID();
    const passwordHash = hashPassword(password);

    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await client.query(
      `INSERT INTO public.tenant_subscriptions (tenant_id, plan_code, status, max_channels)
       VALUES ($1::uuid, $2, 'trialing', $3)`,
      [tenantId, safePlan, maxChannels]
    );
    await client.query(
      `INSERT INTO public.tenant_users (tenant_id, email, password_hash, role)
       VALUES ($1::uuid, $2, $3, 'owner')`,
      [tenantId, email, passwordHash]
    );
    await client.query("COMMIT");

    const token = signTenantSession(tenantId);
    return res.status(201).json({ ok: true, token, tenant_id: tenantId });
  } catch {
    await client.query("ROLLBACK").catch(() => {});
    return res.status(400).json({ ok: false, error: "registration_unavailable" });
  } finally {
    client.release();
  }
});

authRouter.post("/api/auth/login", async (req, res) => {
  if (!bootstrapEnabled()) {
    return res.status(403).json({ ok: false, error: "password_auth_disabled" });
  }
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
