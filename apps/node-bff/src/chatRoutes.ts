import { Router, type Request, type Response, type NextFunction } from "express";
import type { Pool } from "pg";
import { type TenantRequest } from "./tenantAuth.js";
import { requireIdentity } from "./identityAuth.js";
import { createPgPool } from "./dbConfig.js";
import { redactLogText } from "./logRedact.js";
import { resolveActiveWebChannelConnection, webIdentity } from "./webChannel.js";

const DEFAULT_GROQ_BASE_URL = "https://api.groq.com/openai/v1";
const DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b";

const READ_ONLY_SYSTEM_PROMPT =
  "You are SIFI, a read-only advisory assistant for this workspace. " +
  "Answer using only the supplied tenant host/probe context and chat history. " +
  "Never emit tool calls or remote shell commands, never execute or claim to have executed host changes, " +
  "and never request or reveal secrets, tokens, credentials, or agent.env contents. " +
  "If asked to run commands, install software, or modify a server, state that SIFI Chat is read-only/advisory " +
  "and offer safe manual review steps.";

const SENSITIVE_KEY_RE = /secret|token|password|api[_-]?key|private|credential|authorization|environ|\benv\b|\.env/i;
const SECRET_ASSIGNMENT_RE = /(SIFI_AGENT_HOST_SECRET|GROQ_API_KEY|LLM_API_KEY|TELEGRAM_BOT_TOKEN|SESSION_SIGNING_SECRET|CHANNEL_CREDENTIALS_KEY|POSTGRES_PASSWORD|REDIS_PASSWORD|SIFI_ENROLL_TOKEN)\s*[=:]\s*\S+/gi;
const TOKEN_VALUE_RE = /\b(sifi_tok|sifi_host|sifi_enroll)_[A-Za-z0-9_-]{8,}\b/g;
const CONNECTION_URL_RE = /(?:postgres(?:ql)?|rediss?|amqps?):\/\/[^\s"']+/gi;

export function redactContextText(value: string, limit = 600): string {
  return value
    .replace(SECRET_ASSIGNMENT_RE, "$1=[REDACTED]")
    .replace(TOKEN_VALUE_RE, "$1_[REDACTED]")
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, "Bearer [REDACTED]")
    .replace(CONNECTION_URL_RE, "[REDACTED_URL]")
    .slice(0, limit);
}

export function sanitizeHostContext(value: unknown, depth = 0): unknown {
  if (depth >= 4) return "[pruned]";
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) =>
      typeof item === "string" ? redactContextText(item, 300) : sanitizeHostContext(item, depth + 1)
    );
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [rawKey, item] of Object.entries(value as Record<string, unknown>).slice(0, 40)) {
      const key = rawKey.slice(0, 64);
      if (SENSITIVE_KEY_RE.test(key)) continue;
      if (typeof item === "string") out[key] = redactContextText(item);
      else if (typeof item === "number" || typeof item === "boolean" || item === null) out[key] = item;
      else out[key] = sanitizeHostContext(item, depth + 1);
    }
    return out;
  }
  if (typeof value === "string") return redactContextText(value);
  return value;
}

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

export interface ChatQueryable {
  query: Pool["query"];
  connect: Pool["connect"];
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

type ChatTurn = { role: string; content: string };

type GroqConfig = {
  baseUrl: string;
  model: string;
  apiKey: string;
  timeoutMs: number;
};

function groqConfig(): GroqConfig {
  const baseUrl = (process.env.GROQ_BASE_URL || DEFAULT_GROQ_BASE_URL).trim().replace(/\/+$/, "");
  const model = (process.env.GROQ_MODEL || "").trim() || DEFAULT_GROQ_MODEL;
  const apiKey = (process.env.GROQ_API_KEY || "").trim();
  const timeoutSeconds = Number(process.env.LLM_TIMEOUT_SECONDS || "45");
  const safeTimeout = Number.isFinite(timeoutSeconds) ? Math.max(5, Math.min(timeoutSeconds, 120)) : 45;
  return { baseUrl, model, apiKey, timeoutMs: safeTimeout * 1000 };
}

async function* streamGroqDeltas(
  config: GroqConfig,
  messages: ChatTurn[],
  signal: AbortSignal
): AsyncGenerator<string> {
  const controller = new AbortController();
  const onAbort = () => controller.abort();
  signal.addEventListener("abort", onAbort, { once: true });
  const timer = setTimeout(() => controller.abort(), config.timeoutMs);
  try {
    const res = await fetch(`${config.baseUrl}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${config.apiKey}`,
        Accept: "text/event-stream",
      },
      body: JSON.stringify({
        model: config.model,
        messages,
        stream: true,
        max_tokens: 1200,
        temperature: 0.2,
      }),
      signal: controller.signal,
    });
    if (!res.ok || !res.body) {
      throw new Error(`groq_upstream_${res.status}`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let newline = buffer.indexOf("\n");
      while (newline >= 0) {
        const line = buffer.slice(0, newline).trim();
        buffer = buffer.slice(newline + 1);
        newline = buffer.indexOf("\n");
        if (!line.startsWith("data:")) continue;
        const payload = line.slice(5).trim();
        if (!payload || payload === "[DONE]") return;
        let parsed: { choices?: Array<{ delta?: { content?: unknown } }> };
        try {
          parsed = JSON.parse(payload);
        } catch {
          continue;
        }
        const delta = parsed.choices?.[0]?.delta?.content;
        if (typeof delta === "string" && delta) yield delta;
      }
    }
  } finally {
    clearTimeout(timer);
    signal.removeEventListener("abort", onAbort);
  }
}

async function loadChatContext(
  db: ChatQueryable,
  tenantId: string,
  externalUserId: string
): Promise<{ hosts: unknown[]; history: ChatTurn[] }> {
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const hostResult = await client.query(
      `SELECT hostname, host_uid, os_name, os_version, agent_version, probe_json, last_heartbeat_at
       FROM public.tenant_hosts
       WHERE tenant_id = $1::uuid AND revoked_at IS NULL
       ORDER BY last_heartbeat_at DESC NULLS LAST
       LIMIT 5`,
      [tenantId]
    );
    const historyResult = await client.query(
      `SELECT role, content
       FROM public.chat_history
       WHERE tenant_id = $1::uuid AND external_user_id = $2 AND role IN ('user', 'assistant')
       ORDER BY created_at DESC
       LIMIT 12`,
      [tenantId, externalUserId]
    );
    await client.query("COMMIT");
    return {
      hosts: Array.isArray(hostResult.rows)
        ? hostResult.rows.map((row) => sanitizeHostContext(row))
        : [],
      history: Array.isArray(historyResult.rows)
        ? historyResult.rows
            .slice()
            .reverse()
            .map((row) => ({
              role: row.role === "assistant" ? "assistant" : "user",
              content: redactContextText(String(row.content || ""), 4000),
            }))
        : [],
    };
  } catch (err) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
}

async function persistChatTurns(
  db: ChatQueryable,
  tenantId: string,
  channelId: string | null,
  externalUserId: string,
  userText: string,
  assistantText: string
): Promise<void> {
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await client.query(
      `INSERT INTO public.chat_history (tenant_id, channel_connection_id, external_user_id, role, content)
       VALUES
         ($1::uuid, $2::uuid, $3, 'user', $4),
         ($1::uuid, $2::uuid, $3, 'assistant', $5)`,
      [tenantId, channelId, externalUserId, userText.slice(0, 4000), assistantText.slice(0, 4000)]
    );
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK").catch(() => undefined);
    console.warn("[chat] history persist failed", redactLogText(err));
  } finally {
    client.release();
  }
}

export function createChatRouter(deps: {
  db?: ChatQueryable;
  identityMiddleware?: (req: Request, res: Response, next: NextFunction) => void;
} = {}): Router {
  const chatRouter = Router();
  const db = deps.db;
  const identityMiddleware = deps.identityMiddleware || requireIdentity;

  chatRouter.post("/api/chat", identityMiddleware, asyncRoute(async (req: TenantRequest, res) => {
    const tenantId = req.tenantId;
    if (!tenantId) {
      res.status(401).json({ ok: false, error: "invalid_identity" });
      return;
    }
    const text = typeof req.body?.text === "string" ? req.body.text.trim() : "";
    if (!text || text.length > 4000) {
      res.status(400).json({ ok: false, error: "invalid_text" });
      return;
    }
    const config = groqConfig();
    if (!config.apiKey) {
      res.status(503).json({ ok: false, error: "groq_unavailable", message: "Chat is temporarily unavailable." });
      return;
    }
    const activeDb = db || getPool();
    const channelId = await resolveActiveWebChannelConnection(activeDb, tenantId);
    if (!channelId) {
      res.status(503).json({ ok: false, error: "web_chat_unavailable" });
      return;
    }
    const externalUserId = webIdentity(tenantId);
    const context = await loadChatContext(activeDb, tenantId, externalUserId);
    const hostContextBlock = context.hosts.length
      ? `\n\nRead-only tenant host/probe context:\n${JSON.stringify(context.hosts)}`
      : "\n\nRead-only tenant host/probe context: none available.";
    const messages: ChatTurn[] = [
      { role: "system", content: READ_ONLY_SYSTEM_PROMPT + hostContextBlock },
      ...context.history,
      { role: "user", content: redactContextText(text, 4000) },
    ];

    res.status(200);
    res.set({
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    res.flushHeaders?.();

    const controller = new AbortController();
    res.on("close", () => controller.abort());
    let full = "";
    try {
      for await (const delta of streamGroqDeltas(config, messages, controller.signal)) {
        full += delta;
        res.write(`event: delta\ndata: ${JSON.stringify({ delta })}\n\n`);
      }
      if (!full.trim()) throw new Error("empty_groq_stream");
      await persistChatTurns(activeDb, tenantId, channelId, externalUserId, text, full);
      if (!res.writableEnded) {
        res.write(`event: done\ndata: ${JSON.stringify({ ok: true })}\n\n`);
      }
    } catch (err) {
      console.warn("[chat] stream dropped", redactLogText(err));
      if (!res.writableEnded) {
        res.write(
          `event: error\ndata: ${JSON.stringify({ error: "dropped_stream", message: "Response stream dropped. Please retry." })}\n\n`
        );
      }
    } finally {
      if (!res.writableEnded) res.end();
    }
  }));

  chatRouter.get("/api/chat/messages", identityMiddleware, asyncRoute(async (req: TenantRequest, res) => {
    const tenantId = req.tenantId;
    if (!tenantId) {
      res.status(401).json({ ok: false, error: "invalid_identity" });
      return;
    }
    const activeDb = db || getPool();
    const client = await activeDb.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const result = await client.query(
        `SELECT role, content, created_at, metadata
         FROM public.chat_history
         WHERE tenant_id = $1::uuid AND external_user_id = $2
         ORDER BY created_at ASC
         LIMIT 100`,
        [tenantId, webIdentity(tenantId)]
      );
      await client.query("COMMIT");
      res.json({ messages: result.rows || [] });
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }));

  return chatRouter;
}

export const chatRouter = createChatRouter();
