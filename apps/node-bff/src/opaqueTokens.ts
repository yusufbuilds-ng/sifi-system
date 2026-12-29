import crypto from "node:crypto";
import { Pool } from "pg";
import { createPgPool } from "./dbConfig.js";

export const OPAQUE_TOKEN_PREFIX = "sifi_tok_";

export interface TokenQueryable {
  query<T = Record<string, unknown>>(
    text: string,
    values?: unknown[]
  ): Promise<{ rows: T[]; rowCount?: number | null }>;
}

export interface TokenClient extends TokenQueryable {
  release(): void;
}

export interface TokenPool extends TokenQueryable {
  connect(): Promise<TokenClient>;
}

export interface OpaqueTokenRecord {
  id: string;
  tenant_id: string;
  token_prefix: string;
  scopes: string[];
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
}

export interface IssueOpaqueTokenOptions {
  tenantId: string;
  userId: string;
  scopes?: string[];
  ttlSeconds?: number | null;
  graceSeconds?: number;
  createdBy?: string | null;
}

export interface IssuedOpaqueToken {
  raw: string;
  token: OpaqueTokenRecord;
}

let pool: Pool | null = null;
export function getTokenPool(): TokenPool {
  if (pool) return pool;
  pool = createPgPool({
    max: 4,
    hostEnv: ["POSTGRES_HOST", "PGHOST"],
    portEnv: ["POSTGRES_PORT", "PGPORT"],
    databaseEnv: ["POSTGRES_DB", "PGDATABASE"],
    userEnv: ["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"],
    passwordEnv: ["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"],
    defaultDatabase: "sifi_db",
  });
  return pool;
}

export function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

export function generateOpaqueToken(): { raw: string; prefix: string; hash: string } {
  const raw = `${OPAQUE_TOKEN_PREFIX}${crypto.randomBytes(32).toString("base64url")}`;
  return { raw, prefix: raw.slice(0, 13), hash: sha256Hex(raw) };
}

export async function issueOpaqueToken(
  options: IssueOpaqueTokenOptions,
  db: TokenPool = getTokenPool()
): Promise<IssuedOpaqueToken> {
  const scopes = (options.scopes || [])
    .filter((scope): scope is string => typeof scope === "string" && scope.trim().length > 0)
    .map((scope) => scope.trim().slice(0, 64))
    .slice(0, 32);
  if (!options.userId) throw new Error("user_required");
  const ttlSeconds = options.ttlSeconds ?? 86400;
  if (ttlSeconds !== null && (!Number.isFinite(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > 86400)) {
    throw new Error("invalid_ttl_seconds");
  }
  const graceSeconds = options.graceSeconds ?? 0;
  if (!Number.isFinite(graceSeconds) || graceSeconds < 0 || graceSeconds > 604800) {
    throw new Error("invalid_grace_seconds");
  }

  const generated = generateOpaqueToken();
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [options.tenantId]);
    if (graceSeconds > 0) {
      await client.query(
        `UPDATE public.tenant_auth_tokens
         SET expires_at = LEAST(
           COALESCE(expires_at, now() + ($2::text || ' seconds')::interval),
           now() + ($2::text || ' seconds')::interval
         )
         WHERE tenant_id = $1::uuid AND user_id=$3 AND revoked_at IS NULL`,
        [options.tenantId, String(Math.trunc(graceSeconds)),options.userId]
      );
    } else {
      await client.query(
        `UPDATE public.tenant_auth_tokens
         SET revoked_at = now()
         WHERE tenant_id = $1::uuid AND user_id=$2 AND revoked_at IS NULL`,
        [options.tenantId,options.userId]
      );
    }
    const inserted = await client.query<OpaqueTokenRecord>(
      `INSERT INTO public.tenant_auth_tokens
         (tenant_id, token_prefix, token_hash, scopes, created_by, expires_at,user_id)
       VALUES (
         $1::uuid,
         $2,
         $3,
         $4::text[],
         $5,
         CASE WHEN $6::bigint IS NULL THEN NULL ELSE now() + ($6::bigint * interval '1 second') END,$7
       )
       RETURNING id, tenant_id, token_prefix, scopes, created_at, expires_at, revoked_at, last_used_at`,
      [
        options.tenantId,
        generated.prefix,
        generated.hash,
        scopes,
        options.createdBy ?? null,
        ttlSeconds === null ? null : String(Math.trunc(ttlSeconds)),options.userId,
      ]
    );
    await client.query("COMMIT");
    return { raw: generated.raw, token: inserted.rows[0] };
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

export async function revokeOpaqueToken(
  options: { tenantId: string; tokenId?: string },
  db: TokenQueryable = getTokenPool()
): Promise<number> {
  const result = await db.query<{ id: string }>(
    `UPDATE public.tenant_auth_tokens
     SET revoked_at = now()
     WHERE tenant_id = $1::uuid AND revoked_at IS NULL
       AND ($2::uuid IS NULL OR id = $2::uuid)
     RETURNING id`,
    [options.tenantId, options.tokenId ?? null]
  );
  return result.rowCount ?? result.rows.length;
}

export async function touchOpaqueToken(
  options: { tenantId: string; tokenId: string },
  db: TokenQueryable = getTokenPool()
): Promise<void> {
  await db.query(
    `UPDATE public.tenant_auth_tokens
     SET last_used_at = now()
     WHERE tenant_id = $1::uuid AND id = $2::uuid AND revoked_at IS NULL
       AND (expires_at IS NULL OR expires_at > now())`,
    [options.tenantId, options.tokenId]
  );
}
