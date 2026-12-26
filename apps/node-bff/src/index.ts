import dns from "node:dns";
import net from "node:net";
dns.setDefaultResultOrder("ipv4first");
if (typeof net.setDefaultAutoSelectFamily === "function") {
  net.setDefaultAutoSelectFamily(false);
}
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import express from "express";
import { Queue } from "bullmq";
import { getRedisConnectionConfig } from "./redisConfig.js";
import { redactLogText } from "./logRedact.js";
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
import { getAgentRouter, startExpirySweeper } from "./agentRoutes.js";
import { authRouter } from "./authRoutes.js";
import { enterpriseAuthRouter } from "./enterpriseAuth.js";
import { identityRouter } from "./identityAuth.js";
import { billingRouter, stripeWebhookRouter } from "./billingRoutes.js";
import { applySecurityHeaders, installApiNotFound, installErrorHandler } from "./httpSecurity.js";

function requiredEnv(name: string): string {
  const v = process.env[name];
  if (typeof v !== "string" || v.trim().length === 0) {
    throw new Error(`Missing required env: ${name}`);
  }
  return v.trim();
}

function requireAnyEnv(names: string[]): void {
  if (names.some((name) => typeof process.env[name] === "string" && process.env[name]!.trim().length > 0)) return;
  throw new Error(`Missing required env: one of ${names.join(", ")}`);
}

function validateRuntimeEnv(): void {
  // DB: DATABASE_URL or explicit fallback set
  if (!(typeof process.env.DATABASE_URL === "string" && process.env.DATABASE_URL.trim())) {
    requireAnyEnv(["POSTGRES_HOST", "PGHOST"]);
    requireAnyEnv(["POSTGRES_PORT", "PGPORT"]);
    requireAnyEnv(["POSTGRES_DB", "PGDATABASE"]);
    requireAnyEnv(["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"]);
    requireAnyEnv(["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"]);
  }
  // Redis: URL or host
  if (!(typeof process.env.REDIS_URL === "string" && process.env.REDIS_URL.trim())) {
    requiredEnv("REDIS_HOST");
  }
  // Session signing: fail closed before serving auth
  requireAnyEnv(["SESSION_SIGNING_SECRET", "CHANNEL_CREDENTIALS_KEY"]);
}

validateRuntimeEnv();

const app = express();
app.disable("x-powered-by");
app.use(applySecurityHeaders);
app.use("/webhooks/slack", express.raw({ type: "application/json" }));
app.use("/webhooks/discord", express.raw({ type: "application/json" }));
app.use("/webhooks/stripe", express.raw({ type: "application/json" }));
app.use(express.json({ limit: "256kb" }));

const connection = getRedisConnectionConfig();

const inboundWorker = startInboundWorker();
const outboundWorker = startOutboundWorker();
const connectorWorker = startConnectorWorker();
const webhookSecret = (process.env.TELEGRAM_WEBHOOK_SECRET || "").trim();

function verifyTelegramSecret(headerVal: string | undefined): boolean {
  if (!webhookSecret) return false;
  if (!headerVal) return false;
  const a = Buffer.from(headerVal, "utf8");
  const b = Buffer.from(webhookSecret, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

app.get("/health", (_req, res) => {
  res.json({ ok: true });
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
      has_title: Boolean(chat.title),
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
          console.warn("[tg:getChatMember] non-ok", resp.status, redactLogText(await resp.text().catch(() => "")).slice(0, 200));
        }
      } catch (err) {
        console.error("[tg:getChatMember] error", redactLogText(err));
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
          console.log("[tg:discovery_recorded]", JSON.stringify({ chat_id: String(chat.id), row_count: r.rowCount }));
        } catch (err) {
          console.error("[tg:discovery_record_error]", redactLogText(err));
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

const stopExpirySweeper = startExpirySweeper();

const portRaw = (process.env.PORT || process.env.NODE_PORT || "").trim();
if (!portRaw) {
  throw new Error("Missing required env: PORT (or NODE_PORT)");
}
const port = Number(portRaw);
if (!Number.isFinite(port) || port <= 0) {
  throw new Error("Invalid PORT/NODE_PORT");
}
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
app.use(getAgentRouter());

app.use("/api", (_req, res) => {
  res.status(404).json({ ok: false, error: "not_found" });
});

function resolveWebProtoDist(): string | null {
  const candidates = [
    process.env.WEB_PROTO_DIST,
    path.resolve(__dirname, "../../web-proto/dist"),
    path.resolve(process.cwd(), "apps/web-proto/dist"),
    path.resolve(process.cwd(), "../web-proto/dist"),
    "/app/web-proto/dist",
  ].filter((v): v is string => typeof v === "string" && v.trim().length > 0);
  for (const dir of candidates) {
    const indexPath = path.join(dir, "index.html");
    if (fs.existsSync(indexPath)) return dir;
  }
  return null;
}

const webProtoDist = resolveWebProtoDist();
if (webProtoDist) {
  app.use(express.static(webProtoDist, { index: false, maxAge: "1h" }));
  app.get(/^\/(?!api(?:\/|$)|webhooks(?:\/|$)|health$).*/, (_req, res) => {
    res.sendFile(path.join(webProtoDist, "index.html"));
  });
  console.log(`[node-bff] serving web-proto from ${webProtoDist}`);
} else {
  console.warn("[node-bff] web-proto dist not found; API-only mode");
}

installApiNotFound(app);
installErrorHandler(app);

const server = app.listen(port, "0.0.0.0", () => {
  console.log(`node-bff listening on :${port}`);
});
server.requestTimeout = 30_000;
server.headersTimeout = 35_000;
server.keepAliveTimeout = 5_000;

let shuttingDown = false;
async function shutdown(signal: string) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[node-bff] shutting down (${signal})`);
  server.close(() => {
    // closed
  });
  const force = setTimeout(() => process.exit(1), 15_000);
  force.unref();
  stopExpirySweeper();
  await Promise.allSettled([
    outboundWorker.close(),
    inboundWorker?.close() ?? Promise.resolve(),
    connectorWorker?.close() ?? Promise.resolve(),
    inboundQueue.close(),
    connectorCommandQueue.close(),
    connectorResultQueue.close(),
  ]);
  clearTimeout(force);
  process.exit(0);
}

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

process.on("unhandledRejection", (err) => {
  console.error("[node-bff] unhandledRejection", redactLogText(err));
});
process.on("uncaughtException", (err) => {
  console.error("[node-bff] uncaughtException", redactLogText(err));
  void shutdown("uncaughtException");
});
