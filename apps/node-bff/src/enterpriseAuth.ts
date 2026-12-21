import crypto from "node:crypto";
import net from "node:net";
import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import { signTenantSession } from "./tenantAuth.js";

const REDIS_HOST = process.env.REDIS_HOST || "redis";
const REDIS_PORT = Number(process.env.REDIS_PORT || "6379");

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

function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function clientIp(req: Request): string {
  const forwarded = (req.header("x-forwarded-for") || "").split(",")[0]?.trim();
  const candidate = forwarded || req.socket.remoteAddress || "unknown";
  return candidate.replace(/^::ffff:/, "");
}

function redisCommand(parts: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: REDIS_HOST, port: REDIS_PORT });
    const payload =
      `*${parts.length}\r\n` +
      parts.map((p) => `$${Buffer.byteLength(p)}\r\n${p}\r\n`).join("");
    let buf = "";
    socket.setTimeout(1500);
    socket.on("connect", () => socket.write(payload));
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.includes("\r\n")) {
        socket.end();
        resolve(buf.trim());
      }
    });
    socket.on("timeout", () => {
      socket.destroy();
      reject(new Error("redis_timeout"));
    });
    socket.on("error", reject);
  });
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

    const redirectUri = process.env.SSO_CALLBACK_URL || "http://127.0.0.1:4000/api/auth/sso/callback";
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

enterpriseAuthRouter.post("/api/auth/sso/exchange", async (req, res) => {
  const state = String(req.body?.state || "");
  const email = String(req.body?.email || "").trim().toLowerCase();
  const subjectId = String(req.body?.subject_id || "").trim();
  if (!state || !email || !subjectId) {
    return res.status(401).json({ ok: false, error: "authentication_failed" });
  }
  if (!(await enforceAuthRateLimit(req, res, email))) return;

  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    const claimed = await client.query<{ domain: string }>(
      `UPDATE public.auth_oidc_states
       SET consumed_at = now()
       WHERE state_hash = $1
         AND consumed_at IS NULL
         AND expires_at > now()
       RETURNING domain`,
      [sha256Hex(state)]
    );
    const domain = claimed.rows[0]?.domain;
    if (!domain || !email.endsWith(`@${domain}`)) {
      await client.query("ROLLBACK");
      return res.status(401).json({ ok: false, error: "authentication_failed" });
    }

    const user = await client.query<{ tenant_id: string }>(
      `SELECT u.tenant_id
       FROM public.tenant_users u
       JOIN public.tenant_sso_providers p ON p.tenant_id = u.tenant_id
       WHERE lower(u.email) = $1 AND lower(p.domain) = $2 AND p.enabled = true
       LIMIT 1`,
      [email, domain]
    );
    if (!user.rowCount) {
      await client.query("ROLLBACK");
      return res.status(401).json({ ok: false, error: "authentication_failed" });
    }

    await client.query(
      "UPDATE public.tenant_users SET auth_provider = 'oidc', subject_id = $2, last_login_at = now() WHERE lower(email) = $1",
      [email, subjectId]
    );
    await client.query("COMMIT");

    const tenantId = user.rows[0].tenant_id;
    return res.json({ ok: true, token: signTenantSession(tenantId, 86400, "sso"), tenant_id: tenantId });
  } catch {
    await client.query("ROLLBACK").catch(() => {});
    return res.status(401).json({ ok: false, error: "authentication_failed" });
  } finally {
    client.release();
  }
});
