import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import { redisCommand } from "./redisConfig.js";
import { createPgPool } from "./dbConfig.js";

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
    defaultDatabase: "sifi",
  });
  return pool;
}

function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function clientIp(req: Request): string {
  const forwarded = (req.header("x-forwarded-for") || "").split(",")[0]?.trim();
  const candidate = forwarded || req.socket.remoteAddress || "unknown";
  return candidate.replace(/^::ffff:/, "");
}


async function isThrottled(bucket: string, limit: number, windowSec: number): Promise<boolean> {
  const key = `sifi:rl:${sha256Hex(bucket)}`;
  try {
    const raw = await redisCommand(["INCR", key]);
    const count = Number(raw.replace(/^\:/, ""));
    if (count === 1) {
      await redisCommand(["EXPIRE", key, String(windowSec)]);
    }
    return Number.isFinite(count) && count > limit;
  } catch {
    // Fail closed on auth abuse endpoints if Redis is unreachable
    return true;
  }
}

export async function enforceAuthRateLimit(
  req: Request,
  res: Response,
  email?: string
): Promise<boolean> {
  const ip = clientIp(req);
  const ipBlocked = await isThrottled(`ip:${ip}`, 20, 60);
  const emailBlocked = email ? await isThrottled(`email:${email.toLowerCase()}`, 8, 300) : false;
  if (ipBlocked || emailBlocked) {
    res.status(429).json({ ok: false, error: "authentication_failed" });
    return false;
  }
  return true;
}

export const enterpriseAuthRouter = Router();

enterpriseAuthRouter.post("/api/auth/sso/discover", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const domain = email.includes("@") ? email.split("@")[1] : "";
  if (!domain) {
    return res.status(400).json({ ok: false, error: "authentication_failed" });
  }
  if (!(await enforceAuthRateLimit(req, res, email))) return;

  const client = await getPool().connect();
  try {
    const found = await client.query<{ provider_type: string; enabled: boolean }>(
      "SELECT provider_type, enabled FROM public.tenant_sso_providers WHERE lower(domain) = $1 LIMIT 1",
      [domain]
    );
    // Blind response: reveal only whether enterprise SSO is routed, never tenant names/IDs
    const ssoEnabled = Boolean(found.rows[0]?.enabled);
    return res.json({ ok: true, sso_enabled: ssoEnabled });
  } finally {
    client.release();
  }
});

enterpriseAuthRouter.post("/api/auth/sso/start", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const domain = email.includes("@") ? email.split("@")[1] : "";
  if (!domain) {
    return res.status(400).json({ ok: false, error: "authentication_failed" });
  }
  if (!(await enforceAuthRateLimit(req, res, email))) return;

  const client = await getPool().connect();
  try {
    const prov = await client.query<{ issuer_url: string; client_id: string }>(
      "SELECT issuer_url, client_id FROM public.tenant_sso_providers WHERE lower(domain) = $1 AND enabled = true LIMIT 1",
      [domain]
    );
    if (!prov.rowCount) {
      return res.status(401).json({ ok: false, error: "authentication_failed" });
    }

    const state = crypto.randomBytes(24).toString("base64url");
    const nonce = crypto.randomBytes(24).toString("base64url");
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");

    await client.query(
      `INSERT INTO public.auth_oidc_states (state_hash, domain, nonce_hash, code_verifier_hash, expires_at)
       VALUES ($1, $2, $3, $4, now() + interval '10 minutes')`,
      [sha256Hex(state), domain, sha256Hex(nonce), sha256Hex(verifier)]
    );

    const redirectUri = (process.env.SSO_CALLBACK_URL || "").trim();
    if (!redirectUri) {
      return res.status(503).json({ ok: false, error: "sso_not_configured" });
    }
    const authorizeUrl = new URL("/authorize", prov.rows[0].issuer_url);
    authorizeUrl.searchParams.set("response_type", "code");
    authorizeUrl.searchParams.set("client_id", prov.rows[0].client_id);
    authorizeUrl.searchParams.set("redirect_uri", redirectUri);
    authorizeUrl.searchParams.set("scope", "openid email profile");
    authorizeUrl.searchParams.set("state", state);
    authorizeUrl.searchParams.set("nonce", nonce);
    authorizeUrl.searchParams.set("code_challenge", challenge);
    authorizeUrl.searchParams.set("code_challenge_method", "S256");

    return res.json({ ok: true, authorize_url: authorizeUrl.toString() });
  } finally {
    client.release();
  }
});

// A browser-supplied subject is not verified proof of identity.
enterpriseAuthRouter.post("/api/auth/sso/exchange", (_req,res) => {
  res.status(403).json({error:"sso_disabled_for_beta"});
});
