import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import { type TenantRequest } from "./tenantAuth.js";
import { requireIdentity } from "./identityAuth.js";
import { inboundQueue } from "./ingressQueue.js";
import { createPgPool } from "./dbConfig.js";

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
  pool = createPgPool({
    max: 4,
    hostEnv: ["POSTGRES_HOST", "PGHOST"],
    portEnv: ["POSTGRES_PORT", "PGPORT"],
    databaseEnv: ["POSTGRES_DB", "PGDATABASE"],
    userEnv: ["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"],
    passwordEnv: ["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"],
    defaultDatabase: "sifi",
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

    const fallbackConnId = process.env.DEFAULT_CHANNEL_CONNECTION_ID?.trim() || "";
    let connectionId = "";
    const client = await getPool().connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const tenantConn = await client.query("SELECT id FROM public.channel_connections WHERE tenant_id = $1::uuid AND is_active = true ORDER BY created_at DESC NULLS LAST LIMIT 1", [tenantId]);
      if (tenantConn.rowCount) {
        connectionId = String(tenantConn.rows[0].id);
      } else if (fallbackConnId) {
        const defConn = await client.query("SELECT id FROM public.channel_connections WHERE id = $1::uuid AND tenant_id = $2::uuid AND is_active = true", [fallbackConnId, tenantId]);
        if (defConn.rowCount) connectionId = String(defConn.rows[0].id);
      }
      if (!connectionId) {
        const bindingConn = await client.query("SELECT id FROM public.channel_bindings WHERE tenant_id = $1::uuid AND status = 'active' ORDER BY created_at DESC NULLS LAST LIMIT 1", [tenantId]);
        if (bindingConn.rowCount) connectionId = String(bindingConn.rows[0].id);
      }
      await client.query("COMMIT");
    } catch (err) { await client.query("ROLLBACK").catch(() => {}); throw err; } finally { client.release(); }
    if (!connectionId) return res.status(503).json({ ok: false, error: "web_chat_unavailable" });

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
