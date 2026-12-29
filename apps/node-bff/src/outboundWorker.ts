import {telegramActor} from "./tenantResolver.js";
import dns from "node:dns";
import net from "node:net";
dns.setDefaultResultOrder("ipv4first");
if (typeof net.setDefaultAutoSelectFamily === "function") {
  net.setDefaultAutoSelectFamily(false);
}
dns.setDefaultResultOrder("ipv4first");
import crypto from "node:crypto";
import { Worker, type Job } from "bullmq";
import { Pool } from "pg";
import { getRedisConnectionConfig } from "./redisConfig.js";
import { createPgPool as createPgPoolFromConfig } from "./dbConfig.js";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface OutboundJobData {
  member_id?: string;
  job_id?: string;
  direction?: string;
  tenant_id?: string;
  channel_type?: string;
  channel_connection_id?: string;
  external_chat_id?: string;
  text?: string;
  discord_application_id?: string;
  discord_interaction_token?: string;
}

interface ChannelRow {
  id: string;
  tenant_id: string;
  channel_type: string;
  encrypted_credentials: string;
  is_active: boolean;
}

export function createPgPool(): Pool {
  return createPgPoolFromConfig({
    max: 5,
    hostEnv: ["POSTGRES_HOST", "PGHOST"],
    portEnv: ["POSTGRES_PORT", "PGPORT"],
    databaseEnv: ["POSTGRES_DB", "PGDATABASE"],
    userEnv: ["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"],
    passwordEnv: ["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"],
    defaultDatabase: "sifi",
  });
}

function decryptBotToken(ciphertext: string): string {
  const key = Buffer.from(process.env.CHANNEL_CREDENTIALS_KEY || "", "hex");
  if (key.length !== 32) {
    throw new Error("CHANNEL_CREDENTIALS_KEY must be 32-byte hex");
  }
  const parts = ciphertext.split(":");
  if (parts.length !== 3) {
    throw new Error("Malformed encrypted_credentials format");
  }
  const [ivHex, tagHex, encHex] = parts;
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(ivHex, "hex")
  );
  decipher.setAuthTag(Buffer.from(tagHex, "hex"));
  return Buffer.concat([
    decipher.update(Buffer.from(encHex, "hex")),
    decipher.final(),
  ])
    .toString("utf8")
    .trim();
}

async function fetchActiveChannelConnection(
  pool: Pool,
  tenantId: string,
  connectionId: string,
  channelType: string
): Promise<ChannelRow> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    if (process.env.PG_SET_ROLE) { await client.query("SET LOCAL ROLE " + process.env.PG_SET_ROLE.replace(/[^a-zA-Z0-9_]/g, "")); }
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [
      tenantId,
    ]);
    const res = await client.query<ChannelRow>(
      `SELECT id, tenant_id, channel_type, encrypted_credentials, is_active
        FROM channel_connections
        WHERE id = $1 AND tenant_id = $2 AND channel_type = $3
        LIMIT 1`,
      [connectionId, tenantId, channelType]

    );
    await client.query("COMMIT");
    const row = res.rows[0];
    if (!row || !row.is_active) {
      throw new Error(`Active ${channelType} channel_connection not found for tenant`);
    }
    return row;
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

async function sendTelegramMessage(
  botToken: string,
  chatId: string,
  text: string
): Promise<void> {
  const endpoint = new URL(
    `https://api.telegram.org/bot${botToken}/sendMessage`
  );
  if (endpoint.hostname !== "api.telegram.org" || endpoint.protocol !== "https:") {
    throw new Error("Blocked non-Telegram egress target");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  try {
    const resp = await fetch(endpoint.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: chatId,
        text,
        disable_web_page_preview: true,
      }),
      signal: controller.signal,
    });
    if (!resp.ok) {
      throw new Error(`Telegram API HTTP ${resp.status}`);
    }
  } catch (err) {
    const e = err as (Error & { cause?: { code?: string; message?: string } });
    const cause = e?.cause ? ` (cause=${e.cause.code || e.cause.message || "unknown"})` : "";
    const msg = (err instanceof Error ? err.message : "unknown egress error") + cause;
    throw new Error(msg.replace(/bot[^/\s]+/g, "bot[REDACTED]"));
  } finally {
    clearTimeout(timer);
  }
}

async function sendSlackMessage(
  token: string,
  channelId: string,
  text: string
): Promise<void> {
  const endpoint = new URL("https://slack.com/api/chat.postMessage");
  if (endpoint.hostname !== "slack.com" || endpoint.protocol !== "https:") {
    throw new Error("Blocked non-Slack egress target");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  try {
    const resp = await fetch(endpoint.toString(), {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json; charset=utf-8",
      },
      body: JSON.stringify({
        channel: channelId,
        text: text.slice(0, 4000),
        unfurl_links: false,
        unfurl_media: false,
      }),
      signal: controller.signal,
    });
    if (!resp.ok) {
      throw new Error(`Slack API HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as { ok?: boolean; error?: string };
    if (!data.ok) {
      throw new Error(`Slack API ${String(data.error || "error")}`);
    }
  } finally {
    clearTimeout(timer);
  }
}

async function sendDiscordMessage(
  botToken: string,
  channelId: string,
  text: string
): Promise<void> {
  const endpoint = new URL(`https://discord.com/api/v10/channels/${encodeURIComponent(channelId)}/messages`);
  if (endpoint.hostname !== "discord.com" || endpoint.protocol !== "https:") {
    throw new Error("Blocked non-Discord egress target");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  try {
    const resp = await fetch(endpoint.toString(), {
      method: "POST",
      headers: {
        Authorization: `Bot ${botToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ content: text.slice(0, 2000), allowed_mentions: { parse: [] } }),
      signal: controller.signal,
    });
    if (!resp.ok) {
      throw new Error(`Discord API HTTP ${resp.status}`);
    }
  } finally {
    clearTimeout(timer);
  }
}

async function sendDiscordInteractionFollowup(
  applicationId: string,
  interactionToken: string,
  text: string
): Promise<void> {
  const endpoint = new URL(`https://discord.com/api/v10/webhooks/${encodeURIComponent(applicationId)}/${encodeURIComponent(interactionToken)}`);
  if (endpoint.hostname !== "discord.com" || endpoint.protocol !== "https:") {
    throw new Error("Blocked non-Discord egress target");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  try {
    const resp = await fetch(endpoint.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: text.slice(0, 2000), allowed_mentions: { parse: [] } }),
      signal: controller.signal,
    });
    if (!resp.ok) {
      throw new Error(`Discord API HTTP ${resp.status}`);
    }
  } finally {
    clearTimeout(timer);
  }
}

export function startOutboundWorker(): Worker<OutboundJobData> {
  const connection = getRedisConnectionConfig();
  const telegramDeliveryEnabled = process.env.TELEGRAM_DELIVERY_ENABLED === "true";
  const slackDeliveryEnabled = process.env.SLACK_DELIVERY_ENABLED === "true";
  const discordDeliveryEnabled = process.env.DISCORD_DELIVERY_ENABLED === "true";
  const pool = createPgPool();

  const worker = new Worker<OutboundJobData>(
    "sifi-outbound",
    async (job: Job<OutboundJobData>) => {
      const data = job.data || {};
      const tenantId = typeof data.tenant_id === "string" ? data.tenant_id : "";
      const connectionId =
        typeof data.channel_connection_id === "string"
          ? data.channel_connection_id
          : "";
      const chatId =
        typeof data.external_chat_id === "string" ? data.external_chat_id : "";
      const text = typeof data.text === "string" ? data.text.slice(0, 4096) : "";
      const channelType = typeof data.channel_type === "string" ? data.channel_type : "telegram";

      if (
        !UUID_RE.test(tenantId) ||
        !UUID_RE.test(connectionId) ||
        !chatId ||
        chatId === "unknown"
      ) {
        throw new Error(`Invalid outbound payload on job ${job.id}`);
      }

      if (channelType !== "telegram" && channelType !== "slack" && channelType !== "discord") {
        return { delivered: false, mode: channelType, stored: true };
      }

      const deliveryEnabled =
        channelType === "telegram" ? telegramDeliveryEnabled :
        channelType === "slack" ? slackDeliveryEnabled : discordDeliveryEnabled;
      if (!deliveryEnabled) {
        console.log(
          `[outbound-dry-run] mode=${channelType} job=${job.id} tenant=${tenantId} conn=${connectionId} chat=${chatId} text_chars=${text.length}`
        );
        return { delivered: false, mode: `${channelType}-dry-run` };
      }

      const conn = await fetchActiveChannelConnection(
        pool,
        tenantId,
        connectionId,
        channelType
      );
      const token = decryptBotToken(conn.encrypted_credentials);
      if (channelType === "telegram") {
        const actor = await telegramActor(connectionId,Number(chatId),Number(chatId));
        if (!actor || actor.tenant_id !== tenantId || actor.user_id !== data.member_id || String(Number(chatId)) !== chatId)
          return {delivered:false,mode:"membership_revoked"};
        await sendTelegramMessage(token, chatId, text);
      } else if (channelType === "slack") {
        await sendSlackMessage(token, chatId, text);
      } else {
        const appId = typeof data.discord_application_id === "string" ? data.discord_application_id : "";
        const interactionToken = typeof data.discord_interaction_token === "string" ? data.discord_interaction_token : "";
        if (appId && interactionToken) {
          await sendDiscordInteractionFollowup(appId, interactionToken, text);
        } else {
          await sendDiscordMessage(token, chatId, text);
        }
      }
      return { delivered: true, mode: channelType };
    },
    {
      connection,
      concurrency: 2,
      removeOnComplete: { count: 500 },
      removeOnFail: { count: 1000 },
    }
  );

  worker.on("failed", (job, err) => {
    const safeMsg = (err?.message || "error").replace(
      /bot[^/\s]+/g,
      "bot[REDACTED]"
    );
    console.error(`[outbound-worker] failed job=${job?.id}: ${safeMsg}`);
  });

  worker.on("closed", async () => {
    await pool.end().catch(() => {});
  });

  return worker;
}
