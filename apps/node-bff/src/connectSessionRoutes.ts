import { requireAdmin } from "./rbac.js";
import crypto from "node:crypto";
import { Router } from "express";
import { type TenantRequest } from "./tenantAuth.js";
import { requireIdentity } from "./identityAuth.js";
import { channelAllowedForPlan, planChannelLimit } from "./planPolicy.js";
import pg from "pg";
import { buildPgPoolConfig } from "./dbConfig.js";
let _pgPool: pg.Pool | null = null;
function getPgPool(): pg.Pool {
  if (_pgPool) return _pgPool;
  _pgPool = new pg.Pool(buildPgPoolConfig({
    max: 10,
    hostEnv: ["POSTGRES_HOST", "PG_HOST", "PGHOST"],
    portEnv: ["POSTGRES_PORT", "PG_PORT", "PGPORT"],
    databaseEnv: ["POSTGRES_DB", "PGDATABASE"],
    userEnv: ["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"],
    passwordEnv: ["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"],
    defaultDatabase: "sifi_db",
  }));
  return _pgPool;
}

export const connectSessionRouter = Router();

connectSessionRouter.post("/api/connect-sessions", requireIdentity, requireAdmin, async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const userId = tenantId;
  const channelType = String(req.body?.channel_type || "");
  if (!["telegram", "slack", "discord"].includes(channelType)) {
    return res.status(400).json({ ok: false, error: "invalid_channel_type" });
  }

  const rawToken = crypto.randomBytes(24).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
  const botUsername = (process.env.TELEGRAM_BOT_USERNAME || "").replace(/^@/, "");

  const client = await getPgPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);

    const subRes = await client.query<{ status: string; plan_code: string; max_channels: number }>(
      "SELECT status, plan_code, max_channels FROM public.tenant_subscriptions WHERE tenant_id = $1::uuid FOR UPDATE",
      [tenantId]
    );
    const sub = subRes.rows[0];
    if (!sub || !["trialing", "active"].includes(sub.status)) {
      await client.query("ROLLBACK");
      return res.status(402).json({ ok: false, error: "subscription_inactive" });
    }
    if (!channelAllowedForPlan(sub.plan_code, channelType)) {
      await client.query("ROLLBACK");
      return res.status(403).json({ ok: false, error: "channel_not_entitled" });
    }

    const cap = planChannelLimit(sub.plan_code);
    const activeRes = await client.query<{ cnt: string }>(
      "SELECT count(*)::text AS cnt FROM public.channel_bindings WHERE tenant_id = $1::uuid AND status = 'active'",
      [tenantId]
    );
    const activeCount = Number(activeRes.rows[0]?.cnt || "0");
    if (activeCount >= cap) {
      await client.query("ROLLBACK");
      return res.status(409).json({
        ok: false,
        error: "channel_quota_exceeded",
        active_count: activeCount,
        max_channels: cap,
      });
    }

    const ins = await client.query<{ id: string; status: string; expires_at: string }>(
      `INSERT INTO public.channel_connect_sessions
         (tenant_id, created_by_user_id, channel_type, session_token_hash, status)
       VALUES ($1::uuid, $2::uuid, $3, $4, 'pending')
       RETURNING id, status, expires_at`,
      [tenantId, userId, channelType, tokenHash]
    );
    await client.query("COMMIT");

    const connectUrl =
      channelType === "telegram" && botUsername
        ? `https://t.me/${botUsername}?startgroup=${rawToken}`
        : null;

    return res.status(201).json({
      ok: true,
      session: {
        ...ins.rows[0],
        channel_type: channelType,
        connect_url: connectUrl,
        token_hint: rawToken.slice(0, 8),
      },
    });
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
});

connectSessionRouter.get("/api/connect-sessions/:id", requireIdentity, requireAdmin, async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const sessionId = String(req.params.id || "");
  const client = await getPgPool().connect();
  try {
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const r = await client.query(
      `SELECT id, channel_type, status, discovered_chats, selected_external_chat_id, expires_at, completed_at
       FROM public.channel_connect_sessions
       WHERE id = $1::uuid AND tenant_id = $2::uuid`,
      [sessionId, tenantId]
    );
    if (!r.rows[0]) {
      return res.status(404).json({ ok: false, error: "session_not_found" });
    }
    return res.json({ ok: true, session: r.rows[0] });
  } finally {
    client.release();
  }
});

connectSessionRouter.post("/api/connect-sessions/:id/select", requireIdentity, requireAdmin, async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const sessionId = String(req.params.id || "");
  const externalChatId = String(req.body?.external_chat_id || "").trim();
  if (!externalChatId) {
    return res.status(400).json({ ok: false, error: "missing_external_chat_id" });
  }

  const client = await getPgPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);

    const sessRes = await client.query<{
      channel_type: string;
      status: string;
      expires_at: string;
      discovered_chats: Array<{ chat_id?: string; actor_id?: string; verified_admin?: boolean }>;
    }>(
      `SELECT channel_type, status, expires_at, discovered_chats
       FROM public.channel_connect_sessions
       WHERE id = $1::uuid AND tenant_id = $2::uuid
       FOR UPDATE`,
      [sessionId, tenantId]
    );
    const sess = sessRes.rows[0];
    if (!sess) {
      await client.query("ROLLBACK");
      return res.status(404).json({ ok: false, error: "session_not_found" });
    }
    if (new Date(sess.expires_at).getTime() <= Date.now()) {
      await client.query("ROLLBACK");
      return res.status(410).json({ ok: false, error: "session_expired" });
    }

    const candidate = (sess.discovered_chats || []).find(
      (c) => String(c.chat_id || "") === externalChatId && c.verified_admin === true
    );
    if (!candidate) {
      await client.query("ROLLBACK");
      return res.status(403).json({ ok: false, error: "unverified_or_unknown_chat" });
    }

    const subRes = await client.query<{ status: string; max_channels: number }>(
      "SELECT status, max_channels FROM public.tenant_subscriptions WHERE tenant_id = $1::uuid FOR UPDATE",
      [tenantId]
    );
    const sub = subRes.rows[0];
    if (!sub || !["trialing", "active"].includes(sub.status)) {
      await client.query("ROLLBACK");
      return res.status(402).json({ ok: false, error: "subscription_inactive" });
    }

    const activeRes = await client.query<{ cnt: string }>(
      "SELECT count(*)::text AS cnt FROM public.channel_bindings WHERE tenant_id = $1::uuid AND status = 'active'",
      [tenantId]
    );
    if (Number(activeRes.rows[0]?.cnt || "0") >= sub.max_channels) {
      await client.query("ROLLBACK");
      return res.status(409).json({ ok: false, error: "channel_quota_exceeded" });
    }

    const existing = await client.query<{ id: string }>(
      `SELECT id FROM public.channel_bindings
       WHERE channel_type = $1 AND external_chat_id = $2 AND status = 'active'`,
      [sess.channel_type, externalChatId]
    );
    if (existing.rows[0]) {
      await client.query("ROLLBACK");
      return res.status(409).json({ ok: false, error: "chat_already_bound" });
    }

    const binding = await client.query<{ id: string; channel_type: string; status: string }>(
      `INSERT INTO public.channel_bindings
         (tenant_id, channel_type, external_chat_id, external_user_id, status, claimed_at)
       VALUES ($1::uuid, $2, $3, $4, 'active', now())
       RETURNING id, channel_type, status`,
      [tenantId, sess.channel_type, externalChatId, String(candidate.actor_id || "unknown")]
    );

    await client.query(
      `UPDATE public.channel_connect_sessions
       SET status = 'completed',
           selected_external_chat_id = $1,
           selected_external_user_id = $2,
           completed_at = now()
       WHERE id = $3::uuid`,
      [externalChatId, String(candidate.actor_id || "unknown"), sessionId]
    );

    await client.query("COMMIT");
    return res.status(200).json({ ok: true, binding: binding.rows[0] });
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
});

connectSessionRouter.post("/api/connect-sessions/:id/discover", requireIdentity, requireAdmin, async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const sessionId = String(req.params.id || "");
  const manualChatId = String(req.body?.chat_id || "").trim();
  const botToken = process.env.TELEGRAM_BOT_TOKEN || "";

  const client = await getPgPool().connect();
  try {
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const sessRes = await client.query(
      `SELECT id, channel_type, status, expires_at
       FROM public.channel_connect_sessions
       WHERE id = $1::uuid AND tenant_id = $2::uuid`,
      [sessionId, tenantId]
    );
    const sess = sessRes.rows[0];
    if (!sess) {
      return res.status(404).json({ ok: false, error: "session_not_found" });
    }
    if (sess.channel_type !== "telegram") {
      return res.status(400).json({ ok: false, error: "unsupported_channel_discovery" });
    }
    if (new Date(sess.expires_at).getTime() <= Date.now()) {
      return res.status(410).json({ ok: false, error: "session_expired" });
    }

    const candidates = new Map<string, { chat_id: string; title: string; chat_type: string; actor_id: string }>();
    type TelegramAdminChat = { chat_id: string; title: string; chat_type: string; actor_id: string };
    function getRecentTelegramAdminChats(): TelegramAdminChat[] {
      return [];
    }
    for (const c of getRecentTelegramAdminChats()) {
      candidates.set(c.chat_id, { chat_id: c.chat_id, title: c.title, chat_type: c.chat_type, actor_id: c.actor_id });
    }
    if (manualChatId) {
      candidates.set(manualChatId, { chat_id: manualChatId, title: manualChatId, chat_type: "group", actor_id: "" });
    }

    let botId = "";
    if (botToken && candidates.size > 0) {
      try {
        const meResp = await fetch(`https://api.telegram.org/bot${botToken}/getMe`, { signal: AbortSignal.timeout(4000) });
        if (meResp.ok) {
          const meData = (await meResp.json()) as { ok?: boolean; result?: { id?: number | string } };
          if (meData?.ok && meData.result?.id !== undefined) botId = String(meData.result.id);
        }
      } catch {}
    }

    let discoveredCount = 0;
    for (const cand of candidates.values()) {
      if (!botToken) continue;
      let verified = false;
      let title = cand.title;
      let chatType = cand.chat_type;
      try {
        const chatResp = await fetch(
          `https://api.telegram.org/bot${botToken}/getChat?chat_id=${encodeURIComponent(cand.chat_id)}`,
          { signal: AbortSignal.timeout(4000) }
        );
        if (chatResp.ok) {
          const chatData = (await chatResp.json()) as { ok?: boolean; result?: { title?: string; type?: string } };
          if (chatData?.ok && chatData.result) {
            title = String(chatData.result.title || title || cand.chat_id);
            chatType = String(chatData.result.type || chatType || "group");
          }
        }
        if (botId) {
          const memResp = await fetch(
            `https://api.telegram.org/bot${botToken}/getChatMember?chat_id=${encodeURIComponent(cand.chat_id)}&user_id=${encodeURIComponent(botId)}`,
            { signal: AbortSignal.timeout(4000) }
          );
          if (memResp.ok) {
            const memData = (await memResp.json()) as { ok?: boolean; result?: { status?: string } };
            verified = ["creator", "administrator"].includes(String(memData?.result?.status || ""));
          }
        }
      } catch {}

      if (verified) {
        const rec = await client.query<{ discovered_count: number }>(
          "SELECT * FROM public.record_connect_session_chat($1, $2, $3, $4, $5, NULL)",
          ["telegram", cand.chat_id, title, chatType, cand.actor_id || tenantId]
        );
        discoveredCount = rec.rows[0]?.discovered_count ?? discoveredCount;
      }
    }

    const updated = await client.query(
      `SELECT id, channel_type, status, discovered_chats, selected_external_chat_id, expires_at, completed_at
       FROM public.channel_connect_sessions
       WHERE id = $1::uuid AND tenant_id = $2::uuid`,
      [sessionId, tenantId]
    );
    return res.json({ ok: true, discovered_count: discoveredCount, session: updated.rows[0] });
  } finally {
    client.release();
  }
});
