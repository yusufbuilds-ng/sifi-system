import crypto from "node:crypto";
import type { Request } from "express";

export interface TenantRequest extends Request {
  tenantId?: string;
}

export type SessionSource = "bootstrap" | "sso";

export interface VerifiedSession {
  tenantId: string;
  source: SessionSource;
  userId: string;
  sessionId: string;
}

function getSessionSecret(): string {
  const secret = process.env.SESSION_SIGNING_SECRET || process.env.CHANNEL_CREDENTIALS_KEY;
  if (!secret || secret.length < 16) {
    throw new Error("Missing SESSION_SIGNING_SECRET or CHANNEL_CREDENTIALS_KEY");
  }
  return secret;
}

export function signTenantSession(
  tenantId: string,
  userId: string, sessionId: string,
  ttlSeconds = 86400,
  source: SessionSource = "bootstrap"
): string {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const payload = Buffer.from(JSON.stringify({ tid: tenantId, uid: userId, sid: sessionId, exp, src: source })).toString("base64url");
  const sig = crypto
    .createHmac("sha256", getSessionSecret())
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

export function verifyTenantSession(token: string): VerifiedSession | null {
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto
    .createHmac("sha256", getSessionSecret())
    .update(payload)
    .digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
      tid?: string; uid?: string; sid?: string;
      exp?: number;
      src?: string;
    };
    if (!parsed.tid || !parsed.uid || !parsed.sid || typeof parsed.exp !== "number") return null;
    if (parsed.exp <= Math.floor(Date.now() / 1000)) return null;
    const source = parsed.src === "sso"
      ? "sso"
      : parsed.src === "bootstrap" || parsed.src === undefined
        ? "bootstrap"
        : null;
    if (!source) return null;
    return { tenantId: parsed.tid, userId: parsed.uid, sessionId: parsed.sid, source };
  } catch {
    return null;
  }
}

export async function issueSession(db: import("pg").PoolClient, tenant: string, user: string) {
  const sid = crypto.randomUUID();
  const token = signTenantSession(tenant, user, sid);
  await db.query("INSERT INTO public.user_sessions(id,tenant_id,user_id) VALUES($1,$2,$3)", [sid,tenant,user]);
  return token;
}
