import dns from "node:dns";
import net from "node:net";
dns.setDefaultResultOrder("ipv4first");
if (typeof net.setDefaultAutoSelectFamily === "function") {
  net.setDefaultAutoSelectFamily(false);
}
import crypto from "node:crypto";
import express from "express";
import { Queue } from "bullmq";
import { startOutboundWorker } from "./outboundWorker.js";
import { resolveTelegramConnectionBySecret, resolveTelegramTenantId } from "./tenantResolver.js";

const app = express();
app.use(express.json({ limit: "256kb" }));

const connection = {
  host: process.env.REDIS_HOST ?? (() => { throw new Error("Missing REDIS_HOST"); })(),
  port: Number(process.env.REDIS_PORT || 6379),
};

const inboundQueue = new Queue("sifi-inbound", { connection });
const outboundWorker = startOutboundWorker();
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
  if (!headerSecret) {
    return res.status(401).json({ ok: false, error: "unauthorized" });
  }
  const perBotConn = await resolveTelegramConnectionBySecret(headerSecret);
  const legacyOk = process.env.ALLOW_LEGACY_SINGLE_BOT_FALLBACK === "true" && verifyTelegramSecret(headerSecret);
  if (!perBotConn && !legacyOk) {
    return res.status(401).json({ ok: false, error: "unauthorized" });
  }

  const update = req.body ?? {};
  const msg = update.message ?? {};
  const text = typeof msg.text === "string" ? msg.text.trim() : "";

  if (!text) {
    return res.status(200).json({ ok: true, ignored: true });
  }

    let channelConnectionId = perBotConn?.connectionId ?? "";
    let resolvedTenantId = perBotConn?.tenantId ?? "";
    let isActive = perBotConn?.isActive ?? false;

    if (!perBotConn) {
      channelConnectionId =
        process.env.DEFAULT_CHANNEL_CONNECTION_ID ??
        (() => { throw new Error("Missing DEFAULT_CHANNEL_CONNECTION_ID"); })();
      const fallback = await resolveTelegramTenantId(channelConnectionId);
      if (!fallback) {
        return res.status(404).json({ ok: false, error: "unknown_channel_connection" });
      }
      resolvedTenantId = fallback.tenantId;
      isActive = fallback.isActive;
    }

    if (!isActive) {
      return res.status(403).json({ ok: false, error: "inactive_channel_connection" });
    }

    const jobId = String(update.update_id ?? Date.now());
    const payload = {
      job_id: jobId,
      direction: "inbound",
      tenant_id: resolvedTenantId,
      channel_type: "telegram",
      channel_connection_id: channelConnectionId,
    external_user_id: String(msg.from?.id ?? "unknown"),
    external_chat_id: String(msg.chat?.id ?? "unknown"),
    text,
    timestamp: new Date().toISOString(),
  };

  await inboundQueue.add("telegram.message", payload, {
    jobId: `tg-${jobId}`,
    attempts: 3,
    backoff: { type: "exponential", delay: 1000 },
    removeOnComplete: 500,
    removeOnFail: 1000,
  });

  return res.status(200).json({ queued: true, job_id: payload.job_id });
});

const port = Number(process.env.NODE_PORT || 4000);
const server = app.listen(port, () => {
  console.log(`node-bff listening on :${port}`);
});

async function shutdown(signal: string) {
  console.log(`[node-bff] shutting down (${signal})`);
  server.close();
  await outboundWorker.close();
  await inboundQueue.close();
  process.exit(0);
}

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));
