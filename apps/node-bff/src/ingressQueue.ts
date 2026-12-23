import crypto from "node:crypto";
import { Queue, Worker } from "bullmq";
import { Pool } from "pg";
import { getRedisConnectionConfig, redisCommand as redisCmdShared } from "./redisConfig.js";

export type Provider = "slack" | "discord" | "telegram" | "web";

export interface InboundEventJob {
  provider: Provider;
  event_id: string;
  external_chat_id: string;
  external_user_id: string;
  text: string;
  link_code: string | null;
  received_at: string;
}

const LINK_CODE_RE = /\b(SIFI-[A-Z]{2}-\d{6})\b/i;

export function extractLinkCode(text: string): string | null {
  const m = text.match(LINK_CODE_RE);
  return m ? m[1].toUpperCase() : null;
}

export const redisConnection = getRedisConnectionConfig();
export const inboundQueue = new Queue<InboundEventJob>("sifi-inbound", {
  connection: redisConnection,
});

export async function claimEventDedup(provider: Provider, eventId: string): Promise<boolean> {
  const digest = crypto.createHash("sha256").update(`${provider}:${eventId}`).digest("hex");
  const res = await redisCmdShared(["SET", `sifi:evt:${digest}`, "1", "NX", "EX", "86400"]);
  return res.startsWith("+OK");
}

let pool: Pool | null = null;
function getPool(): Pool {
  if (pool) return pool;
  pool = process.env.DATABASE_URL
    ? new Pool({ connectionString: process.env.DATABASE_URL, max: 4 })
    : new Pool({
        host: process.env.POSTGRES_HOST || "postgres",
        port: Number(process.env.POSTGRES_PORT || "5432"),
        database: process.env.POSTGRES_DB || "sifi",
        user: process.env.SIFI_INGRESS_DB_USER || process.env.POSTGRES_USER || "postgres",
        password: process.env.SIFI_INGRESS_DB_PASSWORD || process.env.POSTGRES_PASSWORD,
        max: 4,
      });
  return pool;
}

export function startInboundWorker(): Worker<InboundEventJob> | null {
  if (process.env.ENABLE_NODE_INBOUND_WORKER !== "true") {
    return null;
  }
  return new Worker<InboundEventJob>(
    "sifi-inbound",
    async (job) => {
      const { provider, external_chat_id, external_user_id, link_code } = job.data;
      if (!link_code || !external_chat_id) return { ok: true, skipped: true };

      const client = await getPool().connect();
      try {
        const res = await client.query(
          "SELECT * FROM public.claim_channel_binding($1, $2, $3, $4)",
          [link_code, provider, external_chat_id, external_user_id || "unknown"]
        );
        return { ok: true, claimed: Boolean(res.rowCount), rows: res.rows };
      } finally {
        client.release();
      }
    },
    { connection: redisConnection }
  );
}
