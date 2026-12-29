import {enforceSource, type SourceEnforcer} from "./accessPolicy.js";
import { Router, type NextFunction, type Request, type Response } from "express";
import { verifyTenantSession, type TenantRequest } from "./tenantAuth.js";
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

interface Membership {
  tenant_id: string; user_id: string; role: string; email: string; token_id?: string; scopes?: string[];
}
export async function resolveToken(token: string, db: TokenQueryable = getTokenPool()): Promise<IdentityResolution | null> {
  const kind = classifyIdentityToken(token);
  if (kind === "invalid") return null;
  const session = kind === "hmac" ? verifyTenantSession(token) : null;
  if (kind === "hmac" && !session) return null;
  const result = session
    ? await db.query<Membership>("SELECT * FROM public.resolve_beta_session($1,$2,$3)",
        [session.tenantId,session.userId,session.sessionId])
    : await db.query<Membership>("SELECT * FROM public.resolve_beta_token($1)",[sha256Hex(token)]);
  const row = result.rows[0];
  if (!row?.user_id || !row.tenant_id || !["owner","admin","member"].includes(row.role)) return null;
  if (session && (row.user_id !== session.userId || row.tenant_id !== session.tenantId)) return null;
  if (!session && !row.token_id) return null;
  const provider = session ? (session.source === "sso" ? "sso" : "dev") : "opaque";
  return {tenantId:row.tenant_id, userId:row.user_id, role:row.role, email:row.email, provider,
    subject:session ? provider+":"+row.user_id : "token:"+row.token_id,
    scopes:session ? undefined : row.scopes || []};
}

async function resolveRequest(req: Request, db: TokenQueryable): Promise<IdentityResolution | null> {
  const authorization = req.header("authorization") || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";
  if (!token) throw new IdentityError(401, "invalid_identity");
  const resolved = await resolveToken(token, db);
  if (!resolved) throw new IdentityError(401, "invalid_identity");
  return resolved;
}

export function createRequireIdentity(db: TokenQueryable = getTokenPool(), sourceGuard: SourceEnforcer = enforceSource) {
  return function requireIdentity(req: Request, res: Response, next: NextFunction): void {
    void resolveRequest(req, db)
      .then(async (resolved) => {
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
        if (!(await sourceGuard(req,res,resolved.role))) return;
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
