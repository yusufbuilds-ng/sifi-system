import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import { type TenantRequest } from "./tenantAuth.js";
import { requireIdentity } from "./identityAuth.js";
import { inboundQueue } from "./ingressQueue.js";

function asyncRoute(handler: (req: TenantRequest, res: Response) => Promise<unknown>) {
  return (req: Request, res: Response) => {
    Promise.resolve(handler(req as TenantRequest, res)).catch((err) => {
      console.error("[chat] handler failed", err);
      if (!res.headersSent) {
        res.status(500).json({ ok: false, error: "internal_error" });
      }
    });
  };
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

function webIdentity(tenantId: string): string {
  return `web:${tenantId}`;
}

export const chatRouter = Router();

chatRouter.post("/api/chat", requireIdentity, asyncRoute(async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const text = String(req.body?.text || "").trim().slice(0, 4000);
  if (!text) {
    return res.status(400).json({ ok: false, error: "missing_text" });
  }

  const connectionId = process.env.DEFAULT_CHANNEL_CONNECTION_ID?.trim() || "";
  if (!connectionId) {
    return res.status(503).json({ ok: false, error: "web_chat_unavailable" });
  }

  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const conn = await client.query(
      "SELECT id FROM public.channel_connections WHERE id = $1::uuid AND tenant_id = $2::uuid AND is_active = true",
      [connectionId, tenantId]
    );
    await client.query("COMMIT");
    if (!conn.rowCount) {
      return res.status(403).json({ ok: false, error: "web_chat_unavailable" });
    }
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }

  const jobId = crypto.randomUUID();
  const externalId = webIdentity(tenantId);
  const now = new Date().toISOString();
  const payload = {
    job_id: jobId,
    direction: "inbound",
    tenant_id: tenantId,
    channel_type: "web",
    channel_connection_id: connectionId,
    external_user_id: externalId,
    external_chat_id: externalId,
    text,
    timestamp: now,
    provider: "web" as const,
    event_id: jobId,
    link_code: "",
    received_at: now,
  };

  await inboundQueue.add("web.message", payload, {
    jobId: `web-${jobId}`,
    attempts: 3,
    backoff: { type: "exponential", delay: 1000 },
    removeOnComplete: 500,
    removeOnFail: 1000,
  });

  return res.status(202).json({ ok: true, job_id: `web-${jobId}`, message_id: jobId });
}));

chatRouter.get("/api/chat/messages", requireIdentity, asyncRoute(async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const result = await client.query(
      `SELECT role, content, created_at, metadata->>'job_id' AS job_id
       FROM public.chat_history
       WHERE tenant_id = $1::uuid AND external_user_id = $2
       ORDER BY created_at DESC LIMIT 50`,
      [tenantId, webIdentity(tenantId)]
    );
    await client.query("COMMIT");
    return res.json({ ok: true, messages: result.rows.reverse() });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));
