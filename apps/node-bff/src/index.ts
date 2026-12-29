import { auditLog } from "./auditLog.js";
import { reserveChat } from "./chatRateLimit.js";
import {startHostWatch} from "./monitor.js";
import dns from "node:dns";
import net from "node:net";
dns.setDefaultResultOrder("ipv4first");
if (typeof net.setDefaultAutoSelectFamily === "function") {
  net.setDefaultAutoSelectFamily(false);
}
import fs from "node:fs";
import path from "node:path";
import express from "express";
import { redactLogText } from "./logRedact.js";
import { startOutboundWorker } from "./outboundWorker.js";
import { inboundQueue } from "./ingressQueue.js";
import { connectSessionRouter } from "./connectSessionRoutes.js";
import { chatRouter } from "./chatRoutes.js";
import { connectorRouter } from "./connectorRoutes.js";
import { slackRouter } from "./slackRoutes.js";
import { discordRouter } from "./discordRoutes.js";
import { connectorCommandQueue, connectorResultQueue } from "./connectorQueue.js";
import { resolveTelegramConnectionBySecret, telegramActor } from "./tenantResolver.js";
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
app.use(["/api","/webhooks/telegram"],auditLog);
app.use("/webhooks/slack", express.raw({ type: "application/json" }));
app.use("/webhooks/discord", express.raw({ type: "application/json" }));
app.use("/webhooks/stripe", express.raw({ type: "application/json" }));
app.use(express.json({ limit: "256kb" }));


const outboundWorker = startOutboundWorker();
// Leave pre-beta connector commands untouched until separately reviewed.
app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

app.post("/webhooks/telegram", async (req, res) => {
  const headerSecret = req.header("x-telegram-bot-api-secret-token");
  try {
    if (!headerSecret || headerSecret.length>256) return res.sendStatus(401);
    const resolved = await resolveTelegramConnectionBySecret(headerSecret);
    if (!resolved?.isActive) return res.sendStatus(401);
    const channelConnectionId = resolved.connectionId;
    const update = req.body ?? {};
    const msg = update.message;
    if (!msg || msg.chat?.type !== "private" || msg.from?.is_bot !== false) return res.sendStatus(403);
    const actor = await telegramActor(channelConnectionId,msg.from.id,msg.chat.id);
    if (!actor || actor.tenant_id !== resolved.tenantId) return res.sendStatus(403);
    res.locals.userId = actor.user_id;
    res.locals.tenantId = actor.tenant_id;
    const text = typeof msg.text === "string" ? msg.text.trim() : "";
    if (!Number.isSafeInteger(update.update_id) || !text || text.length>4000) return res.sendStatus(400);
    if (!await reserveChat(actor.tenant_id,actor.user_id,false)) return res.sendStatus(429);
    const jobId = `tg-${channelConnectionId}-${update.update_id}`;
    await inboundQueue.add("telegram.message", {
      job_id: jobId, member_id: actor.user_id, direction: "inbound",
      tenant_id: resolved.tenantId, channel_type: "telegram",
      channel_connection_id: channelConnectionId, external_user_id: String(msg.from.id),
      external_chat_id: String(msg.chat.id), text, timestamp: new Date().toISOString(),
    }, {
      jobId, attempts: 3, backoff: { type: "exponential", delay: 1000 },
      removeOnComplete: 500, removeOnFail: 1000,
    });
    return res.status(200).json({queued:true,job_id:jobId});
  } catch { return res.sendStatus(503); }
});

const stopWatch = startHostWatch();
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
  stopWatch();
  stopExpirySweeper();
  await Promise.allSettled([
    outboundWorker.close(),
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
