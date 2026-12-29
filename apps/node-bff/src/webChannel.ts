import crypto from "node:crypto";

export interface ChannelResolverClient {
  query(sql: string, params?: unknown[]): Promise<{ rows: Array<Record<string, unknown>>; rowCount?: number | null }>;
}

export function webIdentity(tenantId: string, userId: string): string {
  if (!userId) throw new Error("user_required");
  return `web:${tenantId}:${userId}`;
}

export function webChannelId(tenantId: string): string {
  const digest = crypto.createHash("sha256").update(`sifi:web:${tenantId.trim().toLowerCase()}`).digest();
  const bytes = digest.subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20, 32),
  ].join("-");
}

export async function resolveActiveWebChannelConnection(
  client: ChannelResolverClient,
  tenantId: string,
  boundConnectionId?: string | null
): Promise<string | null> {
  const externalId = `web:${tenantId}`;
  const deterministicId = webChannelId(tenantId);
  const hint = typeof boundConnectionId === "string" ? boundConnectionId.trim() : "";
  if (hint) {
    const hinted = await client.query(
      `SELECT id FROM public.channel_connections
       WHERE id = $1::uuid AND tenant_id = $2::uuid AND channel_type = 'web'
         AND is_active = true AND revoked_at IS NULL`,
      [hint, tenantId]
    );
    if (hinted.rows.length && hinted.rows[0].id) return String(hinted.rows[0].id);
  }

  const active = await client.query(
    `SELECT id FROM public.channel_connections
     WHERE tenant_id = $1::uuid AND channel_type = 'web' AND external_id = $2
       AND is_active = true AND revoked_at IS NULL
     ORDER BY created_at DESC NULLS LAST LIMIT 1`,
    [tenantId, externalId]
  );
  if (active.rows.length && active.rows[0].id) return String(active.rows[0].id);

  const reactivated = await client.query(
    `UPDATE public.channel_connections
     SET external_id = $3, encrypted_credentials = '', is_active = true, revoked_at = NULL
     WHERE tenant_id = $1::uuid AND channel_type = 'web'
       AND (external_id = $3 OR id = $2::uuid)
     RETURNING id`,
    [tenantId, deterministicId, externalId]
  );
  if (!reactivated.rows.length) {
    await client.query(
      `INSERT INTO public.channel_connections
         (id, tenant_id, channel_type, external_id, encrypted_credentials, is_active, revoked_at)
       VALUES ($1::uuid, $2::uuid, 'web', $3, '', true, NULL)
       ON CONFLICT DO NOTHING`,
      [deterministicId, tenantId, externalId]
    );
  }

  const verified = await client.query(
    `SELECT id FROM public.channel_connections
     WHERE tenant_id = $1::uuid AND channel_type = 'web' AND external_id = $2
       AND is_active = true AND revoked_at IS NULL
     ORDER BY created_at DESC NULLS LAST LIMIT 1`,
    [tenantId, externalId]
  );
  if (!verified.rows.length || !verified.rows[0].id) return null;
  return String(verified.rows[0].id);
}
