import crypto from "node:crypto";
import { Router, type NextFunction, type Request, type Response } from "express";
import { Pool } from "pg";
import { devAuthEnabled } from "./authMode.js";
import { verifyTenantSession, type TenantRequest } from "./tenantAuth.js";

export type IdentityProvider = "clerk" | "auth0" | "dev" | "sso";

export interface IdentityContext {
  provider: IdentityProvider;
  subject: string;
  email: string;
  role: string;
}

export interface IdentityRequest extends TenantRequest {
  identity?: IdentityContext;
}

interface ProviderConfig {
  name: Exclude<IdentityProvider, "dev" | "sso">;
  issuer: string;
  jwksUrl: string;
  audience?: string;
}

interface Jwk extends crypto.JsonWebKey {
  kid?: string;
  alg?: string;
  use?: string;
}

interface IdentityResolution {
  tenantId: string;
  role: string;
  email: string;
  provider: IdentityProvider;
  subject: string;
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

let pool: Pool | null = null;
function getPool(): Pool {
  if (pool) return pool;
  pool = process.env.DATABASE_URL
    ? new Pool({ connectionString: process.env.DATABASE_URL, max: 4 })
    : new Pool({
        host: process.env.POSTGRES_HOST || "postgres",
        port: Number(process.env.POSTGRES_PORT || "5432"),
        database: process.env.POSTGRES_DB || "sifi_db",
        user: process.env.SIFI_INGRESS_DB_USER || process.env.POSTGRES_USER || "postgres",
        password: process.env.SIFI_INGRESS_DB_PASSWORD || process.env.POSTGRES_PASSWORD,
        max: 4,
      });
  return pool;
}

function envValue(name: string): string {
  return String(process.env[name] || "").trim();
}

export function loadIdentityProviders(): ProviderConfig[] {
  const providers: ProviderConfig[] = [];
  const clerkIssuer = envValue("CLERK_ISSUER");
  const clerkJwksUrl = envValue("CLERK_JWKS_URL");
  if (clerkIssuer && clerkJwksUrl) {
    providers.push({
      name: "clerk",
      issuer: clerkIssuer,
      jwksUrl: clerkJwksUrl,
      audience: envValue("CLERK_AUDIENCE") || undefined,
    });
  }

  const auth0Domain = envValue("AUTH0_DOMAIN");
  if (auth0Domain) {
    providers.push({
      name: "auth0",
      issuer: envValue("AUTH0_ISSUER") || `https://${auth0Domain}/`,
      jwksUrl: envValue("AUTH0_JWKS_URL") || `https://${auth0Domain}/.well-known/jwks.json`,
      audience: envValue("AUTH0_AUDIENCE") || undefined,
    });
  }

  return providers;
}

const jwksCache = new Map<string, { keys: Map<string, Jwk>; fetchedAt: number }>();

async function loadJwk(provider: ProviderConfig, kid: string): Promise<Jwk> {
  const cached = jwksCache.get(provider.name);
  if (cached && Date.now() - cached.fetchedAt < 300000 && cached.keys.has(kid)) {
    return cached.keys.get(kid)!;
  }

  const response = await fetch(provider.jwksUrl, { signal: AbortSignal.timeout(4000) });
  if (!response.ok) throw new IdentityError(503, "identity_unavailable");
  const body = (await response.json()) as { keys?: Jwk[] };
  const keys = new Map<string, Jwk>();
  for (const key of body.keys || []) {
    if (key.kid) keys.set(key.kid, key);
  }
  jwksCache.set(provider.name, { keys, fetchedAt: Date.now() });
  const found = keys.get(kid);
  if (!found) throw new IdentityError(401, "invalid_identity");
  return found;
}

function decodeSegment(segment: string): Buffer {
  return Buffer.from(segment, "base64url");
}

function parseSegment<T>(segment: string): T {
  return JSON.parse(decodeSegment(segment).toString("utf8")) as T;
}

async function verifyJwt(token: string): Promise<{ claims: Record<string, unknown>; provider: ProviderConfig }> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new IdentityError(401, "invalid_identity");
  const header = parseSegment<{ alg?: string; kid?: string }>(parts[0]);
  if (header.alg !== "RS256" || !header.kid) throw new IdentityError(401, "invalid_identity");

  const providers = loadIdentityProviders();
  const claims = parseSegment<Record<string, unknown>>(parts[1]);
  const issuer = typeof claims.iss === "string" ? claims.iss : "";
  const provider = providers.find((candidate) => candidate.issuer === issuer);
  if (!provider) throw new IdentityError(401, "invalid_identity");

  const jwk = await loadJwk(provider, header.kid);
  const verified = crypto.verify(
    "RSA-SHA256",
    Buffer.from(`${parts[0]}.${parts[1]}`),
    crypto.createPublicKey({ key: jwk, format: "jwk" }),
    decodeSegment(parts[2])
  );
  if (!verified) throw new IdentityError(401, "invalid_identity");

  const now = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== "number" || claims.exp <= now) throw new IdentityError(401, "invalid_identity");
  if (typeof claims.nbf === "number" && claims.nbf > now + 5) throw new IdentityError(401, "invalid_identity");
  if (typeof claims.sub !== "string" || !claims.sub) throw new IdentityError(401, "invalid_identity");
  if (provider.audience) {
    const audience = claims.aud;
    const accepted = Array.isArray(audience)
      ? audience.includes(provider.audience)
      : audience === provider.audience;
    if (!accepted) throw new IdentityError(401, "invalid_identity");
  }

  return { claims, provider };
}

async function resolveMembership(
  subject: string,
  email: string,
  providerName: Exclude<IdentityProvider, "dev" | "sso">
): Promise<IdentityResolution | null> {
  const result = await getPool().query<{ tenant_id: string; role: string; email: string }>(
    "SELECT tenant_id, role, email FROM public.resolve_identity_tenant($1, $2, $3)",
    [subject, email, providerName]
  );
  const row = result.rows[0];
  if (!row) return null;
  return {
    tenantId: String(row.tenant_id),
    role: String(row.role),
    email: String(row.email),
    provider: providerName,
    subject,
  };
}

async function resolveSessionMembership(
  tenantId: string,
  provider: "dev" | "sso"
): Promise<IdentityResolution | null> {
  const result = await getPool().query<{ tenant_id: string; role: string; email: string }>(
    "SELECT tenant_id, role, email FROM public.resolve_dev_tenant($1::uuid)",
    [tenantId]
  );
  const row = result.rows[0];
  if (!row) return null;
  return {
    tenantId: String(row.tenant_id),
    role: String(row.role),
    email: String(row.email),
    provider,
    subject: `${provider}:${row.email}`,
  };
}

async function resolveRequest(req: Request): Promise<IdentityResolution | null> {
  const authorization = req.header("authorization") || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";
  if (!token) throw new IdentityError(401, "authentication_required");

  if (token.split(".").length === 3) {
    if (loadIdentityProviders().length === 0) throw new IdentityError(503, "identity_not_configured");
    const { claims, provider } = await verifyJwt(token);
    const subject = String(claims.sub || "");
    const emailClaim = typeof claims.email === "string"
      ? claims.email
      : typeof claims.preferred_username === "string"
        ? claims.preferred_username
        : "";
    const emailVerified = claims.email_verified === true ? emailClaim : "";
    return resolveMembership(subject, emailVerified, provider.name);
  }

  const session = verifyTenantSession(token);
  if (!session) return null;
  if (session.source === "bootstrap" && !devAuthEnabled()) {
    throw new IdentityError(401, "invalid_identity");
  }
  return resolveSessionMembership(session.tenantId, session.source === "sso" ? "sso" : "dev");
}

export function requireIdentity(req: Request, res: Response, next: NextFunction): void {
  void resolveRequest(req)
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
      };
      return next();
    })
    .catch((err: unknown) => {
      const status = err instanceof IdentityError ? err.status : 503;
      const code = err instanceof IdentityError ? err.code : "identity_unavailable";
      if (!(err instanceof IdentityError)) console.error("[identity] resolution failed", err);
      if (!res.headersSent) return res.status(status).json({ ok: false, error: code });
      return next(err);
    });
}

export const identityRouter = Router();

identityRouter.get("/api/auth/config", (_req, res) => {
  const providers = loadIdentityProviders();
  return res.json({
    ok: true,
    mode: providers.length > 0 ? "external" : devAuthEnabled() ? "dev" : "enforced",
    providers: providers.map((provider) => provider.name),
    dev_fallback: devAuthEnabled(),
  });
});

identityRouter.get("/api/auth/me", requireIdentity, (req, res) => {
  const identityReq = req as IdentityRequest;
  return res.json({
    ok: true,
    tenant_id: identityReq.tenantId,
    identity: identityReq.identity,
  });
});
