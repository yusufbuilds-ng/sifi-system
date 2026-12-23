import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import { type TenantRequest } from "./tenantAuth.js";
import { verifySlackSignature } from "./webhookVerify.js";
import { claimEventDedup, extractLinkCode, inboundQueue } from "./ingressQueue.js";
import { channelAllowedForPlan } from "./planPolicy.js";
import { createPgPool } from "./dbConfig.js";

function asyncRoute(handler: (req: TenantRequest, res: Response) => Promise<unknown>) {
  return (req: Request, res: Response) => {
    Promise.resolve(handler(req as TenantRequest, res)).catch((err) => {
      console.error("[slack] handler failed", err);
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
    defaultDatabase: "sifi_db",
  });
  return pool;
}

interface SlackContext {
  tenant_id: string;
  channel_connection_id: string;
  plan_code: string;
  subscription_status: string;
}

interface SlackEvent {
  type?: string;
  channel?: string;
  user?: string;
  text?: string;
  event_ts?: string;
  bot_id?: string;
  subtype?: string;
}

interface SlackEnvelope {
  type?: string;
  challenge?: string;
  event_id?: string;
  event?: SlackEvent;
}

export const slackRouter = Router();

slackRouter.post("/webhooks/slack", asyncRoute(async (req, res) => {
  const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from(JSON.stringify(req.body || {}));
  const verified = verifySlackSignature(
    process.env.SLACK_SIGNING_SECRET,
    req.header("x-slack-request-timestamp"),
    rawBody,
    req.header("x-slack-signature")
  );
  if (!verified) {
    return res.status(401).json({ ok: false, error: "invalid_slack_signature" });
  }

  let envelope: SlackEnvelope;
  try {
    envelope = JSON.parse(rawBody.toString("utf8")) as SlackEnvelope;
  } catch {
    return res.status(400).json({ ok: false, error: "invalid_json" });
  }

  if (envelope.type === "url_verification" && envelope.challenge) {
    return res.json({ challenge: envelope.challenge });
  }

  const event = envelope.event || {};
  if (
    event.bot_id ||
    ["bot_message", "message_changed", "message_deleted"].includes(String(event.subtype || ""))
  ) {
    return res.json({ ok: true, ignored: true });
  }

  const eventId = String(envelope.event_id || event.event_ts || "");
  if (!eventId) {
    return res.status(400).json({ ok: false, error: "missing_event_id" });
  }

  const firstSeen = await claimEventDedup("slack", eventId);
  if (!firstSeen) {
    return res.json({ ok: true, deduped: true, job_id: eventId });
  }

  const channelId = String(event.channel || "");
  const text = String(event.text || "")
    .replace(/<@[A-Z0-9]+>/g, "")
    .trim()
    .slice(0, 4000);
  if (!channelId || !text) {
    return res.json({ ok: true, ignored: true });
  }

  const ctxRes = await getPool().query<SlackContext>(
    "SELECT tenant_id, channel_connection_id, plan_code, subscription_status FROM public.resolve_slack_channel_context($1)",
    [channelId]
  );
  const ctx = ctxRes.rows[0];
  if (!ctx?.tenant_id) {
    return res.status(404).json({ ok: false, error: "unknown_slack_binding" });
  }
  if (!["trialing", "active"].includes(ctx.subscription_status)) {
    return res.status(402).json({ ok: false, error: "subscription_inactive" });
  }
  if (!channelAllowedForPlan(ctx.plan_code, "slack")) {
    return res.status(403).json({ ok: false, error: "channel_not_entitled" });
  }

  const jobId = `slk-${eventId}`;
  const now = new Date().toISOString();
  const payload = {
    job_id: jobId,
    direction: "inbound",
    tenant_id: ctx.tenant_id,
    channel_type: "slack",
    channel_connection_id: ctx.channel_connection_id,
    external_user_id: String(event.user || "unknown").slice(0, 128),
    external_chat_id: channelId,
    text,
    timestamp: now,
    provider: "slack" as const,
    event_id: eventId,
    link_code: extractLinkCode(text),
    received_at: now,
  };

  await inboundQueue.add("slack.message", payload, {
    jobId,
    attempts: 3,
    backoff: { type: "exponential", delay: 1000 },
    removeOnComplete: 500,
    removeOnFail: 1000,
  });

  return res.status(202).json({ queued: true, job_id: jobId });
}));
