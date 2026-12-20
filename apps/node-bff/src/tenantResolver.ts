import { Pool } from "pg";

let pool: Pool | null = null;

function getPool(): Pool {
  if (pool) return pool;
  if (process.env.DATABASE_URL) {
    pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
    return pool;
  }
  pool = new Pool({
    host: process.env.POSTGRES_HOST || "postgres",
    port: Number(process.env.POSTGRES_PORT || "5432"),
    database: process.env.POSTGRES_DB || "sifi",
    user:
      process.env.SIFI_INGRESS_DB_USER ??
      (() => {
        throw new Error("Missing SIFI_INGRESS_DB_USER");
      })(),
    password:
      process.env.SIFI_INGRESS_DB_PASSWORD ??
      (() => {
        throw new Error("Missing SIFI_INGRESS_DB_PASSWORD");
      })(),
    max: 3,
  });
  return pool;
}

export async function resolveTelegramTenantId(
  connectionId: string
): Promise<{ tenantId: string; isActive: boolean } | null> {
  const res = await getPool().query<{ tenant_id: string; is_active: boolean }>(
    "SELECT tenant_id, is_active FROM public.resolve_telegram_connection($1::uuid) LIMIT 1",
    [connectionId]
  );
  const row = res.rows[0];
  if (!row) return null;
  return { tenantId: row.tenant_id, isActive: row.is_active };
}
