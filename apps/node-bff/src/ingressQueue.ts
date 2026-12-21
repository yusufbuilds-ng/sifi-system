import crypto from "node:crypto";
import net from "node:net";
import { Queue, Worker } from "bullmq";
import { Pool } from "pg";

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

const REDIS_HOST = process.env.REDIS_HOST ?? (() => { throw new Error("Missing REDIS_HOST"); })();
const REDIS_PORT = Number(process.env.REDIS_PORT || 6379);

export const redisConnection = { host: REDIS_HOST, port: REDIS_PORT };
export const inboundQueue = new Queue<InboundEventJob>("sifi-inbound", {
  connection: redisConnection,
});

function redisCmd(parts: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: REDIS_HOST, port: REDIS_PORT });
    const payload =
      `*${parts.length}\r\n` +
      parts.map((p) => `$${Buffer.byteLength(p)}\r\n${p}\r\n`).join("");
    let buf = "";
    socket.setTimeout(1500);
    socket.on("connect", () => socket.write(payload));
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.includes("\r\n")) {
        socket.end();
        resolve(buf.trim());
      }
    });
    socket.on("timeout", () => {
      socket.destroy();
      reject(new Error("redis_timeout"));
    });
    socket.on("error", reject);
  });
}

export async function claimEventDedup(provider: Provider, eventId: string): Promise<boolean> {
  const digest = crypto.createHash("sha256").update(`${provider}:${eventId}`).digest("hex");
  const res = await redisCmd(["SET", `sifi:evt:${digest}`, "1", "NX", "EX", "86400"]);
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
