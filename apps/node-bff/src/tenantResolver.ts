import crypto from "node:crypto";
import { Pool } from "pg";
import { createPgPool } from "./dbConfig.js";

let pool: Pool | null = null;

function getPool(): Pool {
  if (pool) return pool;
  pool = createPgPool({
    max: 3,
    hostEnv: ["POSTGRES_HOST", "PGHOST"],
    portEnv: ["POSTGRES_PORT", "PGPORT"],
    databaseEnv: ["POSTGRES_DB", "PGDATABASE"],
    userEnv: ["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"],
    passwordEnv: ["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"],
    defaultDatabase: "sifi",
  });
  return pool;
}

export function hashWebhookSecret(secret: string): string {
  return crypto.createHash("sha256").update(secret, "utf8").digest("hex");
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

export async function resolveTelegramConnectionBySecret(
  secret: string
): Promise<{ connectionId: string; tenantId: string; isActive: boolean } | null> {
  const secretHash = hashWebhookSecret(secret);
  const res = await getPool().query<{ connection_id: string; tenant_id: string; is_active: boolean }>(
    "SELECT connection_id, tenant_id, is_active FROM public.resolve_telegram_connection_by_secret($1) LIMIT 1",
    [secretHash]
  );
  const row = res.rows[0];
  if (!row) return null;
  return { connectionId: row.connection_id, tenantId: row.tenant_id, isActive: row.is_active };
}

export async function telegramActor(connectionId:string, sender:unknown, chat:unknown) {
  if (typeof sender !== "number" || !Number.isSafeInteger(sender) || sender<=0 || chat!==sender) return null;
  const {rows} = await getPool().query("SELECT * FROM public.telegram_actor($1,$2)",[connectionId,sender]);
  const actor = rows[0];
  return actor?.user_id && ["owner","admin","member"].includes(actor.role) ? actor : null;
}
