import { Router, type NextFunction, type Request, type Response } from "express";
import { verifyTenantSession, type VerifiedSession, type TenantRequest } from "./tenantAuth.js";
import { getTokenPool, sha256Hex, OPAQUE_TOKEN_PREFIX, type TokenQueryable } from "./opaqueTokens.js";
import { redactLogText } from "./logRedact.js";

export type IdentityProvider = "dev" | "sso" | "opaque";

export interface IdentityContext {
  provider: IdentityProvider;
  subject: string;
  email: string;
  role: string;
  user_id?: string | null;
  scopes?: string[];
}

export interface IdentityRequest extends TenantRequest {
  identity?: IdentityContext;
}

interface IdentityResolution {
  tenantId: string;
  role: string;
  email: string;
  provider: IdentityProvider;
  subject: string;
  userId?: string | null;
  scopes?: string[];
}

class IdentityError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

const HMAC_TOKEN_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

export function classifyIdentityToken(token: string): "opaque" | "hmac" | "invalid" {
  if (token.startsWith(OPAQUE_TOKEN_PREFIX)) return "opaque";
  if (HMAC_TOKEN_RE.test(token)) return "hmac";
  return "invalid";
}

async function resolveSessionMembership(
  db: TokenQueryable,
  tenantId: string,
  provider: "dev" | "sso"
): Promise<IdentityResolution | null> {
  const result = await db.query<{ tenant_id: string; role: string; email: string }>(
    "SELECT tenant_id, role, email FROM public.resolve_dev_tenant($1::uuid)",
    [tenantId]
  );
  const row = result.rows[0];
  if (!row) return null;
  let userId: string | null = null;
  try {
    const u = await db.query<{ user_id: string }>(
      "SELECT user_id FROM public.resolve_tenant_user_id($1::uuid, $2)",
      [tenantId, String(row.email)]
    );
    userId = u.rows[0]?.user_id ? String(u.rows[0].user_id) : null;
  } catch {
    userId = null;
  }
  return {
    tenantId: String(row.tenant_id),
    role: String(row.role),
    email: String(row.email),
    provider,
    subject: `${provider}:${row.email}`,
    userId,
  };
}

export async function resolveToken(
  token: string,
  db: TokenQueryable = getTokenPool()
): Promise<IdentityResolution | null> {
  const kind = classifyIdentityToken(token);
  if (kind === "opaque") {
    const tokenHash = sha256Hex(token);
    const result = await db.query<{ token_id: string; tenant_id: string; scopes: string[] | null }>(
      "SELECT token_id, tenant_id, scopes FROM public.resolve_tenant_auth_token($1)",
      [tokenHash]
    );
    const row = result.rows[0];
    if (!row) return null;
    const membership = await resolveSessionMembership(db, String(row.tenant_id), "dev");
    if (!membership) return null;
    return {
      ...membership,
      provider: "opaque",
      subject: `token:${String(row.token_id)}`,
      scopes: Array.isArray(row.scopes) ? row.scopes : [],
    };
  }
  if (kind === "hmac") {
    const session: VerifiedSession | null = verifyTenantSession(token);
    if (!session || (session.source !== "bootstrap" && session.source !== "sso")) return null;
    return resolveSessionMembership(db, session.tenantId, session.source === "sso" ? "sso" : "dev");
  }
  return null;
}

async function resolveRequest(req: Request, db: TokenQueryable): Promise<IdentityResolution | null> {
  const authorization = req.header("authorization") || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";
  if (!token) throw new IdentityError(401, "invalid_identity");
  const resolved = await resolveToken(token, db);
  if (!resolved) throw new IdentityError(401, "invalid_identity");
  return resolved;
}

export function createRequireIdentity(db: TokenQueryable = getTokenPool()) {
  return function requireIdentity(req: Request, res: Response, next: NextFunction): void {
    void resolveRequest(req, db)
      .then((resolved) => {
        if (!resolved) {
          return res.status(401).json({ ok: false, error: "invalid_identity" });
        }
        const identityReq = req as IdentityRequest;
        identityReq.tenantId = resolved.tenantId;
        identityReq.identity = {
          provider: resolved.provider,
          subject: resolved.subject,
          email: resolved.email,
          role: resolved.role,
          ...(resolved.userId ? { user_id: resolved.userId } : {}),
          ...(resolved.scopes ? { scopes: resolved.scopes } : {}),
        };
        return next();
      })
      .catch((err: unknown) => {
        if (!(err instanceof IdentityError)) console.error("[identity] resolution failed", redactLogText(err));
        const status = err instanceof IdentityError ? err.status : 503;
        const code = err instanceof IdentityError ? err.code : "identity_unavailable";
        if (!res.headersSent) return res.status(status).json({ ok: false, error: code });
        return next(err);
      });
  };
}

let defaultRequireIdentity: ReturnType<typeof createRequireIdentity> | null = null;
export function requireIdentity(req: Request, res: Response, next: NextFunction): void {
  if (!defaultRequireIdentity) defaultRequireIdentity = createRequireIdentity();
  defaultRequireIdentity(req, res, next);
}

export const identityRouter = Router();

identityRouter.get("/api/auth/config", (_req, res) => {
  return res.json({ ok: true, mode: "password", providers: [] });
});

identityRouter.get("/api/auth/me", requireIdentity, (req, res) => {
  const identityReq = req as IdentityRequest;
  return res.json({
    ok: true,
    tenant_id: identityReq.tenantId,
    identity: identityReq.identity,
  });
});
