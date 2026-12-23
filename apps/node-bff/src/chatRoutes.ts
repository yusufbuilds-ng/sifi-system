import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import { type TenantRequest } from "./tenantAuth.js";
import { requireIdentity } from "./identityAuth.js";
import { inboundQueue } from "./ingressQueue.js";
import { createPgPool } from "./dbConfig.js";
import { redactLogText } from "./logRedact.js";
import { signWebActionSignature } from "./webhookVerify.js";

function asyncRoute(handler: (req: TenantRequest, res: Response) => Promise<unknown>) {
  return (req: Request, res: Response) => {
    Promise.resolve(handler(req as TenantRequest, res)).catch((err) => {
      console.error("[chat] handler failed", redactLogText(err));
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

function webChannelId(tenantId: string): string {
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

type WebActionWebhookPayload = {
  job_id: string;
  tenant_id: string;
  channel_type: "web";
  channel_id: string;
  binding_id: string | null;
  telegram_session: "active" | "relink_required";
  external_user_id: string;
  text: string;
  timestamp: string;
};

function dispatchWebActionWebhook(payload: WebActionWebhookPayload): void {
  const url = process.env.WEB_ACTION_WEBHOOK_URL?.trim();
  const secret = process.env.WEB_ACTION_WEBHOOK_SECRET?.trim();
  if (!url || !secret) return;
  const body = JSON.stringify(payload);
  const signature = signWebActionSignature(secret, body);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2500);
  void fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Sifi-Event": "web.chat.action",
      "X-Sifi-Signature": signature,
    },
    body,
    signal: controller.signal,
  })
    .then((res) => {
      if (!res.ok) {
        console.warn(`[chat] web action webhook failed status=${res.status} reason=non_2xx`);
      }
    })
    .catch((err: unknown) => {
      const reason = err instanceof Error && err.name === "AbortError" ? "timeout" : "network_error";
      console.warn(`[chat] web action webhook failed status=0 reason=${reason}`);
    })
    .finally(() => clearTimeout(timer));
}

export const chatRouter = Router();

chatRouter.post("/api/chat", requireIdentity, asyncRoute(async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const text = String(req.body?.text || "").trim().slice(0, 4000);
  if (!text) {
    return res.status(400).json({ ok: false, error: "missing_text" });
  }

  const channelId = webChannelId(tenantId);
  const normalizedTenantId = tenantId.trim().toLowerCase();
  let bindingId: string | null = null;
  let telegramSession: "active" | "relink_required" = "relink_required";
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await client.query(
      `INSERT INTO public.channel_connections (id, tenant_id, channel_type, external_id, encrypted_credentials)
       VALUES ($1::uuid, $2::uuid, 'web', $3, '')
       ON CONFLICT (id) DO NOTHING`,
      [channelId, tenantId, `web:${normalizedTenantId}`]
    );
    const bindingConn = await client.query(
      "SELECT id, channel_type FROM public.channel_bindings WHERE tenant_id = $1::uuid AND status = 'active' ORDER BY (channel_type = 'telegram') DESC, created_at DESC NULLS LAST LIMIT 1",
      [tenantId]
    );
    if (bindingConn.rowCount) {
      bindingId = String(bindingConn.rows[0].id);
      if (String(bindingConn.rows[0].channel_type) === "telegram") {
        telegramSession = "active";
      }
    }
    await client.query("COMMIT");
  } catch (err) { await client.query("ROLLBACK").catch(() => {}); throw err; } finally { client.release(); }

  const jobId = crypto.randomUUID();
  const externalId = webIdentity(tenantId);
  const now = new Date().toISOString();
  const webhookPayload: WebActionWebhookPayload = {
    job_id: jobId,
    tenant_id: tenantId,
    channel_type: "web",
    channel_id: channelId,
    binding_id: bindingId,
    telegram_session: telegramSession,
    external_user_id: externalId,
    text,
    timestamp: now,
  };
  const payload = {
    ...webhookPayload,
    direction: "inbound",
    channel_connection_id: channelId,
    external_chat_id: externalId,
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

  dispatchWebActionWebhook(webhookPayload);

  return res.status(202).json({
    ok: true,
    job_id: `web-${jobId}`,
    message_id: jobId,
    channel_id: channelId,
    binding_id: bindingId,
    telegram_session: telegramSession,
  });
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
