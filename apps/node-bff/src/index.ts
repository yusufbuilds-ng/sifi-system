import dns from "node:dns";
import net from "node:net";
dns.setDefaultResultOrder("ipv4first");
if (typeof net.setDefaultAutoSelectFamily === "function") {
  net.setDefaultAutoSelectFamily(false);
}
import crypto from "node:crypto";
import express from "express";
import { Queue } from "bullmq";
import { getRedisConnectionConfig } from "./redisConfig.js";
import { startOutboundWorker } from "./outboundWorker.js";
import { claimEventDedup, extractLinkCode, inboundQueue, startInboundWorker } from "./ingressQueue.js";
import { connectSessionRouter } from "./connectSessionRoutes.js";
import { chatRouter } from "./chatRoutes.js";
import { connectorRouter } from "./connectorRoutes.js";
import { slackRouter } from "./slackRoutes.js";
import { discordRouter } from "./discordRoutes.js";
import { connectorCommandQueue, connectorResultQueue, startConnectorWorker } from "./connectorQueue.js";
import { resolveTelegramTenantId } from "./tenantResolver.js";
import { workspaceRouter } from "./workspaceRoutes.js";
import { agentRouter } from "./agentRoutes.js";
import { authRouter } from "./authRoutes.js";
import { enterpriseAuthRouter } from "./enterpriseAuth.js";
import { identityRouter } from "./identityAuth.js";
import { billingRouter, stripeWebhookRouter } from "./billingRoutes.js";

const app = express();
app.use("/webhooks/slack", express.raw({ type: "application/json" }));
app.use("/webhooks/discord", express.raw({ type: "application/json" }));
app.use("/webhooks/stripe", express.raw({ type: "application/json" }));
app.use(express.json({ limit: "256kb" }));

const connection = getRedisConnectionConfig();

const inboundWorker = startInboundWorker();
const outboundWorker = startOutboundWorker();
const connectorWorker = startConnectorWorker();
const webhookSecret = process.env.TELEGRAM_WEBHOOK_SECRET ?? "";

function verifyTelegramSecret(headerVal: string | undefined): boolean {
  if (!webhookSecret) return false;
  if (!headerVal) return false;
  const a = Buffer.from(headerVal, "utf8");
  const b = Buffer.from(webhookSecret, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

app.get("/health", (_req, res) => {
  res.json({ ok: true, service: "node-bff" });
});

app.post("/webhooks/telegram", async (req, res) => {
  const headerSecret = req.header("x-telegram-bot-api-secret-token");
  if (!verifyTelegramSecret(headerSecret)) {
    return res.status(401).json({ ok: false, error: "unauthorized" });
  }

  const update = req.body ?? {};
  if (update.update_id === undefined || update.update_id === null) {
    return res.status(400).json({ ok: false, error: "missing_update_id" });
  }

  const updateId = String(update.update_id);
  const firstSeen = await claimEventDedup("telegram", updateId);
  if (!firstSeen) {
    return res.status(200).json({ ok: true, deduped: true, job_id: updateId });
  }

  const myChatMember = update.my_chat_member;
  if (myChatMember && myChatMember.chat) {
    const chat = myChatMember.chat;
    const chatType = String(chat.type || "");
    const nextStatus = String(myChatMember.new_chat_member?.status || "");
    const actorId = String(myChatMember.from?.id || "");
    const botToken = process.env.TELEGRAM_BOT_TOKEN || "";
    console.log("[tg:my_chat_member]", JSON.stringify({
      update_id: update.update_id,
      chat_id: String(chat.id),
      chat_type: chatType,
      title: String(chat.title || ""),
      next_status: nextStatus,
      actor_id: actorId,
      has_token: Boolean(botToken),
    }));

    if (["group", "supergroup"].includes(chatType) && ["member", "administrator"].includes(nextStatus) && actorId && botToken) {
      let verifiedAdmin = false;
      let memberStatus = "";
      try {
        const url = `https://api.telegram.org/bot${botToken}/getChatMember?chat_id=${encodeURIComponent(String(chat.id))}&user_id=${encodeURIComponent(actorId)}`;
        const resp = await fetch(url, { signal: AbortSignal.timeout(4000) });
        if (resp.ok) {
          const data = (await resp.json()) as { result?: { status?: string } };
          memberStatus = String(data?.result?.status || "");
          verifiedAdmin = ["creator", "administrator"].includes(memberStatus);
        } else {
          console.warn("[tg:getChatMember] non-ok", resp.status, await resp.text().catch(() => ""));
        }
      } catch (err) {
        console.error("[tg:getChatMember] error", err);
        verifiedAdmin = false;
      }

      if (verifiedAdmin) {
        const { createPgPool } = await import("./outboundWorker.js");
        const pool = createPgPool();
        try {
          const r = await pool.query(
            "SELECT * FROM public.record_connect_session_chat($1, $2, $3, $4, $5, NULL)",
            ["telegram", String(chat.id), String(chat.title || ""), chatType, actorId]
          );
          console.log("[tg:discovery_recorded]", JSON.stringify({ chat_id: String(chat.id), rows: r.rows }));
        } catch (err) {
          console.error("[tg:discovery_record_error]", err);
        } finally {
          await pool.end().catch(() => {});
        }
      } else {
        console.warn("[tg:not_admin]", JSON.stringify({ chat_id: String(chat.id), actor_id: actorId, member_status: memberStatus, next_status: nextStatus }));
      }
      return res.status(200).json({ ok: true, discovery_handled: true, verified_admin: verifiedAdmin });
    }
    return res.status(200).json({ ok: true, ignored: true });
  }

  const msg = update.message ?? {};
  const text = typeof msg.text === "string" ? msg.text.trim() : "";

  if (!text) {
    return res.status(200).json({ ok: true, ignored: true });
  }

    const channelConnectionId =
      process.env.DEFAULT_CHANNEL_CONNECTION_ID?.trim() ||
      (() => { throw new Error("Missing DEFAULT_CHANNEL_CONNECTION_ID"); })();

    const resolved = await resolveTelegramTenantId(channelConnectionId);
    if (!resolved) {
      return res.status(404).json({ ok: false, error: "unknown_channel_connection" });
    }
    if (!resolved.isActive) {
      return res.status(403).json({ ok: false, error: "inactive_channel_connection" });
    }

    const jobId = String(update.update_id ?? Date.now());
    const payload = {
      job_id: jobId,
      direction: "inbound",
      tenant_id: resolved.tenantId,
      channel_type: "telegram",
      channel_connection_id: channelConnectionId,
    external_user_id: String(msg.from?.id ?? "unknown"),
    external_chat_id: String(msg.chat?.id ?? "unknown"),
    text,
    timestamp: new Date().toISOString(),
  };

  await inboundQueue.add("telegram.message", {
    ...payload,
    provider: "telegram",
    event_id: String(payload.job_id ?? jobId),
    external_chat_id: String(payload.external_chat_id ?? "unknown"),
    external_user_id: String(payload.external_user_id ?? "unknown"),
    text: String(payload.text ?? ""),
    link_code: extractLinkCode(String(payload.text ?? "")),
    received_at: String(payload.timestamp ?? new Date().toISOString()),
  }, {
    jobId: `tg-${jobId}`,
    attempts: 3,
    backoff: { type: "exponential", delay: 1000 },
    removeOnComplete: 500,
    removeOnFail: 1000,
  });

  return res.status(200).json({ queued: true, job_id: payload.job_id });
});

const port = Number(process.env.PORT || process.env.NODE_PORT || 4000);
app.use(stripeWebhookRouter);
app.use(identityRouter);
app.use(billingRouter);
app.use(enterpriseAuthRouter);
  app.use(authRouter);
  app.use(connectSessionRouter);
  app.use(slackRouter);
  app.use(discordRouter);
  app.use(chatRouter);
  app.use(connectorRouter);
  app.use(workspaceRouter);
  app.use(agentRouter);
  const server = app.listen(port, () => {
  console.log(`node-bff listening on :${port}`);
});

async function shutdown(signal: string) {
    console.log(`[node-bff] shutting down (${signal})`);
    server.close();
    await Promise.allSettled([
      outboundWorker.close(),
      inboundWorker?.close() ?? Promise.resolve(),
      connectorWorker?.close() ?? Promise.resolve(),
      inboundQueue.close(),
      connectorCommandQueue.close(),
      connectorResultQueue.close(),
    ]);
    process.exit(0);
  }

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));
