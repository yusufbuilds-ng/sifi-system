import crypto from "node:crypto";

export type TokenStatus = "active" | "expired" | "revoked";

export interface EnrollmentTokenRow {
  id: string;
  tenant_id: string;
  name: string | null;
  token_prefix: string | null | undefined;
  created_by_user_id: string | null;
  created_by_email?: string | null;
  created_by?: string | null;
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  enrollment_count: number | null | undefined;
  connected_hosts?: number | null;
  used_at?: string | null;
  reusable?: boolean;
}

export interface TokenActor {
  userId: string | null;
  email: string | null;
  role: string;
}

export const MULTI_ENROLL_TOKEN_RE = /^sifi_tok_[A-Za-z0-9_-]{43}$/;
export const LEGACY_ENROLL_TOKEN_RE = /^sifi_enroll_[A-Za-z0-9_-]{32}$/;

export function generateEnrollmentToken(): { raw: string; prefix: string; hash: string } {
  const raw = `sifi_tok_${crypto.randomBytes(32).toString("base64url")}`;
  return { raw, prefix: raw.slice(0, 13), hash: crypto.createHash("sha256").update(raw).digest("hex") };
}

export function maskTokenPrefix(prefix: string | null | undefined): string | null {
  if (!prefix) return null;
  return `${prefix}••••••••`;
}

export function isPrivilegedRole(role: string | null | undefined): boolean {
  return role === "owner" || role === "admin";
}

export function tokenStatus(row: Pick<EnrollmentTokenRow, "revoked_at" | "expires_at">, now: Date = new Date()): TokenStatus {
  if (row.revoked_at) return "revoked";
  if (row.expires_at && new Date(row.expires_at).getTime() <= now.getTime()) return "expired";
  return "active";
}

export function ownsToken(actor: TokenActor, row: EnrollmentTokenRow): boolean {
  if (actor.userId && row.created_by_user_id) return actor.userId === row.created_by_user_id;
  if (actor.email && row.created_by_email) return actor.email.toLowerCase() === row.created_by_email.toLowerCase();
  if (actor.email && row.created_by) return actor.email.toLowerCase() === row.created_by.toLowerCase();
  return false;
}

export function canManageToken(actor: TokenActor, row: EnrollmentTokenRow): boolean {
  return isPrivilegedRole(actor.role) || ownsToken(actor, row);
}

export function visibleTokens(actor: TokenActor, rows: EnrollmentTokenRow[], now: Date = new Date()): Array<Record<string, unknown>> {
  return rows
    .filter((row) => isPrivilegedRole(actor.role) || ownsToken(actor, row))
    .map((row) => serializeEnrollmentToken(row, now));
}

export function serializeEnrollmentToken(row: EnrollmentTokenRow, now: Date = new Date()): Record<string, unknown> {
  return {
    id: row.id,
    name: row.name,
    token_prefix: row.token_prefix || null,
    token_masked: maskTokenPrefix(row.token_prefix),
    created_by_user_id: row.created_by_user_id,
    created_by_email: row.created_by_email ?? row.created_by ?? null,
    created_at: row.created_at,
    last_used_at: row.last_used_at,
    expires_at: row.expires_at,
    revoked_at: row.revoked_at,
    enrollment_count: typeof row.enrollment_count === "number" ? row.enrollment_count : 0,
    connected_hosts: typeof row.connected_hosts === "number" ? row.connected_hosts : 0,
    status: tokenStatus(row, now),
    legacy: Boolean(row.used_at !== undefined && !row.reusable),
  };
}

export function parseCreateTokenInput(body: Record<string, unknown> | undefined): { name: string; expiresAt: string | null } | { error: string } {
  const rawName = typeof body?.name === "string" ? body.name.trim() : "";
  const name = rawName.slice(0, 120) || "Enrollment token";
  let expiresAt: string | null = null;
  const rawExpiresAt = body?.expires_at;
  if (rawExpiresAt !== undefined && rawExpiresAt !== null && rawExpiresAt !== "") {
    if (typeof rawExpiresAt !== "string" || Number.isNaN(Date.parse(rawExpiresAt))) {
      return { error: "invalid_expires_at" };
    }
    expiresAt = new Date(rawExpiresAt).toISOString();
  } else {
    const daysRaw = body?.expires_in_days;
    if (daysRaw !== undefined && daysRaw !== null && daysRaw !== "") {
      const days = Number(daysRaw);
      if (!Number.isFinite(days) || days <= 0 || days > 3650) return { error: "invalid_expires_in_days" };
      expiresAt = new Date(Date.now() + Math.trunc(days) * 86_400_000).toISOString();
    }
  }
  if (expiresAt && new Date(expiresAt).getTime() <= Date.now()) return { error: "invalid_expires_at" };
  return { name, expiresAt };
}
