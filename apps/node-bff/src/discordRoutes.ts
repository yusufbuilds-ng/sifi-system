import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import { type TenantRequest } from "./tenantAuth.js";
import { verifyDiscordSignature } from "./webhookVerify.js";
import { claimEventDedup, extractLinkCode, inboundQueue } from "./ingressQueue.js";
import { channelAllowedForPlan } from "./planPolicy.js";
import { createPgPool } from "./dbConfig.js";

function asyncRoute(handler: (req: TenantRequest, res: Response) => Promise<unknown>) {
  return (req: Request, res: Response) => {
    Promise.resolve(handler(req as TenantRequest, res)).catch((err) => {
      console.error("[discord] handler failed", err);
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

interface DiscordContext {
  tenant_id: string;
  channel_connection_id: string;
  plan_code: string;
  subscription_status: string;
}

interface DiscordInteraction {
  type?: number;
  id?: string;
  application_id?: string;
  token?: string;
  channel_id?: string;
  guild_id?: string;
  channel?: { id?: string };
  data?: { name?: string; options?: Array<{ name?: string; value?: unknown }> };
  member?: { user?: { id?: string; username?: string } };
  user?: { id?: string; username?: string };
  message?: { content?: string };
}

export const discordRouter = Router();

// Discord Interactions endpoint (Ed25519 verified, fail-closed).
discordRouter.post("/webhooks/discord", asyncRoute(async (req, res) => {
  const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from(JSON.stringify(req.body || {}));
  const verified = verifyDiscordSignature(
    process.env.DISCORD_PUBLIC_KEY,
    req.header("x-signature-timestamp") || undefined,
    rawBody,
    req.header("x-signature-ed25519") || undefined
  );
  if (!verified) {
    return res.status(401).json({ ok: false, error: "invalid_discord_signature" });
  }

  let interaction: DiscordInteraction;
  try {
    interaction = JSON.parse(rawBody.toString("utf8")) as DiscordInteraction;
  } catch {
    return res.status(400).json({ ok: false, error: "invalid_json" });
  }

  // PING
  if (interaction.type === 1) {
    return res.json({ type: 1 });
  }

  const eventId = String(interaction.id || "");
  if (!eventId) {
    return res.status(400).json({ ok: false, error: "missing_interaction_id" });
  }

  const firstSeen = await claimEventDedup("discord", eventId);
  if (!firstSeen) {
    return res.json({ type: 4, data: { content: "Already received.", flags: 64 } });
  }

  const channelId = String(interaction.channel_id || interaction.channel?.id || "").trim();
  const userId = String(interaction.member?.user?.id || interaction.user?.id || "unknown").slice(0, 128);
  const optionText = Array.isArray(interaction.data?.options)
    ? interaction.data?.options?.map((o) => String(o?.value ?? "")).join(" ")
    : "";
  const commandName = String(interaction.data?.name || "").trim();
  const text = String(optionText || interaction.message?.content || commandName || "").trim().slice(0, 4000);
  if (!channelId || !text) {
    return res.json({ type: 4, data: { content: "Ignored.", flags: 64 } });
  }

  const ctxRes = await getPool().query<DiscordContext>(
    "SELECT tenant_id, channel_connection_id, plan_code, subscription_status FROM public.resolve_discord_channel_context($1)",
    [channelId]
  );
  const ctx = ctxRes.rows[0];
  if (!ctx?.tenant_id) {
    return res.status(404).json({ ok: false, error: "unknown_discord_binding" });
  }
  if (!["trialing", "active"].includes(ctx.subscription_status)) {
    return res.status(402).json({ ok: false, error: "subscription_inactive" });
  }
  if (!channelAllowedForPlan(ctx.plan_code, "discord")) {
    return res.status(403).json({ ok: false, error: "channel_not_entitled" });
  }

  const jobId = `dc-${eventId}`;
  const now = new Date().toISOString();
  const payload = {
    job_id: jobId,
    direction: "inbound",
    tenant_id: String(ctx.tenant_id),
    channel_type: "discord",
    channel_connection_id: String(ctx.channel_connection_id),
    external_user_id: userId,
    external_chat_id: channelId,
    text,
    timestamp: now,
    provider: "discord" as const,
    event_id: eventId,
    link_code: extractLinkCode(text),
    received_at: now,
    discord_application_id: String(interaction.application_id || ""),
    discord_interaction_token: String(interaction.token || ""),
  };

  await inboundQueue.add("discord.message", payload, {
    jobId,
    attempts: 3,
    backoff: { type: "exponential", delay: 1000 },
    removeOnComplete: 500,
    removeOnFail: 1000,
  });

  // ACK interaction quickly; async reply delivered by outbound worker.
  return res.json({ type: 5, data: { flags: 64 } });
}));
