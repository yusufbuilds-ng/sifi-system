import crypto from "node:crypto";
import type { Request, Response, NextFunction } from "express";

export interface TenantRequest extends Request {
  tenantId?: string;
}

function getSessionSecret(): string {
  const secret = process.env.SESSION_SIGNING_SECRET || process.env.CHANNEL_CREDENTIALS_KEY;
  if (!secret || secret.length < 16) {
    throw new Error("Missing SESSION_SIGNING_SECRET or CHANNEL_CREDENTIALS_KEY");
  }
  return secret;
}

export function signTenantSession(tenantId: string, ttlSeconds = 86400): string {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const payload = Buffer.from(JSON.stringify({ tid: tenantId, exp })).toString("base64url");
  const sig = crypto
    .createHmac("sha256", getSessionSecret())
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

export function verifyTenantSession(token: string): string | null {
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
      tid?: string;
      exp?: number;
    };
    if (!parsed.tid || typeof parsed.exp !== "number") return null;
    if (parsed.exp < Math.floor(Date.now() / 1000)) return null;
    return parsed.tid;
  } catch {
    return null;
  }
}

export function requireTenantSession(req: TenantRequest, res: Response, next: NextFunction) {
  const auth = req.header("authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  const tenantId = token ? verifyTenantSession(token) : null;
  if (!tenantId) {
    return res.status(401).json({ ok: false, error: "invalid_session" });
  }
  req.tenantId = tenantId;
  return next();
}
