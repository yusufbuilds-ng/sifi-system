import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import { requireTenantSession, signTenantSession, type TenantRequest } from "./tenantAuth.js";
import { verifyDiscordSignature, verifySlackSignature } from "./webhookVerify.js";
import { claimEventDedup, extractLinkCode, inboundQueue } from "./ingressQueue.js";

function asyncRoute(handler: (req: TenantRequest, res: Response) => Promise<unknown>) {
  return (req: Request, res: Response) => {
    Promise.resolve(handler(req as TenantRequest, res)).catch((err) => {
      console.error("[workspace] handler failed", err);
      if (!res.headersSent) {
        res.status(500).json({ ok: false, error: "internal_error" });
      }
    });
  };
}

const PLAN_CAPS: Record<"starter" | "growth" | "scale", number> = {
  starter: 1,
  growth: 3,
  scale: 5,
};

let pool: Pool | null = null;
function getPool(): Pool {
  if (pool) return pool;
  pool = process.env.DATABASE_URL
    ? new Pool({ connectionString: process.env.DATABASE_URL, max: 4 })
    : new Pool({
        host: process.env.POSTGRES_HOST || "postgres",
        port: Number(process.env.POSTGRES_PORT || "5432"),
        database: process.env.POSTGRES_DB || "sifi",
        user: process.env.POSTGRES_USER || "postgres",
        password: process.env.POSTGRES_PASSWORD,
        max: 4,
      });
  return pool;
}

export const workspaceRouter = Router();

// Bootstrap a signed session token for a known tenant (replace with password/SSO login in prod)
workspaceRouter.post("/api/auth/session", asyncRoute(async (req, res) => {
  const tenantId = String(req.body?.tenant_id || "").trim();
  const bootstrapKey = req.header("x-bootstrap-key") || "";
  const expectedKey = process.env.SESSION_BOOTSTRAP_KEY || "";
  if (!expectedKey || bootstrapKey !== expectedKey || !tenantId) {
    return res.status(401).json({ ok: false, error: "unauthorized_bootstrap" });
  }
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const sub = await client.query(
      "SELECT tenant_id FROM public.tenant_subscriptions WHERE tenant_id = $1::uuid",
      [tenantId]
    );
    await client.query("COMMIT");
    if (!sub.rowCount) {
      return res.status(404).json({ ok: false, error: "tenant_not_found" });
    }
    return res.json({ ok: true, token: signTenantSession(tenantId), tenant_id: tenantId });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

workspaceRouter.get("/api/workspace", requireTenantSession, asyncRoute(async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const subRes = await client.query<{ plan_code: "starter" | "growth" | "scale"; status: string; max_channels: number }>(
      "SELECT plan_code, status, max_channels FROM public.tenant_subscriptions WHERE tenant_id = $1::uuid",
      [tenantId]
    );
    const bindRes = await client.query<{ channel_type: string; status: string; link_code: string | null }>(
      "SELECT channel_type, status, link_code FROM public.channel_bindings WHERE tenant_id = $1::uuid AND status IN ('active','pending')",
      [tenantId]
    );
    await client.query("COMMIT");
    const sub = subRes.rows[0] ?? { plan_code: "starter", status: "trialing", max_channels: 1 };
    const connected: Record<string, boolean> = { telegram: false, slack: false, discord: false };
    for (const row of bindRes.rows) {
      if (row.status === "active" && row.channel_type in connected) {
        connected[row.channel_type] = true;
      }
    }
    return res.json({ ok: true, tenant_id: tenantId, subscription: sub, connected, bindings: bindRes.rows });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

workspaceRouter.post("/api/bindings/code", requireTenantSession, asyncRoute(async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const channelType = String(req.body?.channel_type || "");
  if (!["telegram", "slack", "discord"].includes(channelType)) {
    return res.status(400).json({ ok: false, error: "invalid_channel_type" });
  }
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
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
    const activeCount = Number(activeRes.rows[0]?.cnt || "0");
    if (activeCount >= sub.max_channels) {
      await client.query("ROLLBACK");
      return res.status(409).json({
        ok: false,
        error: "channel_quota_exceeded",
        active_count: activeCount,
        max_channels: sub.max_channels,
      });
    }
    const linkCode = `SIFI-${channelType.slice(0, 2).toUpperCase()}-${crypto.randomInt(100000, 999999)}`;
    const ins = await client.query<{ id: string; link_code: string; expires_at: string }>(
      `INSERT INTO public.channel_bindings (tenant_id, channel_type, external_chat_id, link_code, status)
       VALUES ($1::uuid, $2, $3, $4, 'pending')
       RETURNING id, link_code, expires_at`,
      [tenantId, channelType, `pending:${linkCode}`, linkCode]
    );
    await client.query("COMMIT");
    return res.status(201).json({ ok: true, binding: ins.rows[0] });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

workspaceRouter.post("/api/bindings/revoke", requireTenantSession, asyncRoute(async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const channelType = String(req.body?.channel_type || "");
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await client.query(
      "UPDATE public.channel_bindings SET status = 'revoked' WHERE tenant_id = $1::uuid AND channel_type = $2 AND status IN ('active','pending')",
      [tenantId, channelType]
    );
    await client.query("COMMIT");
    return res.json({ ok: true });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

workspaceRouter.post("/api/subscription/plan", requireTenantSession, asyncRoute(async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const planCode = String(req.body?.plan_code || "") as "starter" | "growth" | "scale";
  if (!(planCode in PLAN_CAPS)) {
    return res.status(400).json({ ok: false, error: "invalid_plan_code" });
  }
  const maxChannels = PLAN_CAPS[planCode];
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const activeRes = await client.query<{ cnt: string }>(
      "SELECT count(*)::text AS cnt FROM public.channel_bindings WHERE tenant_id = $1::uuid AND status = 'active'",
      [tenantId]
    );
    const activeCount = Number(activeRes.rows[0]?.cnt || "0");
    if (activeCount > maxChannels) {
      await client.query("ROLLBACK");
      return res.status(409).json({
        ok: false,
        error: "disconnect_excess_channels_first",
        active_count: activeCount,
        max_channels: maxChannels,
      });
    }
    const upd = await client.query(
      `UPDATE public.tenant_subscriptions
       SET plan_code = $2, max_channels = $3, updated_at = now()
       WHERE tenant_id = $1::uuid
       RETURNING plan_code, status, max_channels`,
      [tenantId, planCode, maxChannels]
    );
    await client.query("COMMIT");
    return res.json({ ok: true, subscription: upd.rows[0] });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

workspaceRouter.post("/webhooks/slack", asyncRoute(async (req, res) => {
  const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from(JSON.stringify(req.body || {}));
  const ok = verifySlackSignature(
    process.env.SLACK_SIGNING_SECRET,
    req.header("x-slack-request-timestamp"),
    rawBody,
    req.header("x-slack-signature")
  );
  if (!ok) return res.status(401).json({ ok: false, error: "invalid_slack_signature" });
  const parsed = JSON.parse(rawBody.toString("utf8")) as { type?: string; challenge?: string };
  if (parsed.type === "url_verification" && parsed.challenge) {
    return res.json({ challenge: parsed.challenge });
  }
  return res.status(202).json({ ok: true, channel: "slack", queued: false });
}));

workspaceRouter.post("/webhooks/discord", asyncRoute(async (req, res) => {
  const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from(JSON.stringify(req.body || {}));
  const ok = verifyDiscordSignature(
    process.env.DISCORD_PUBLIC_KEY,
    req.header("x-signature-timestamp"),
    rawBody,
    req.header("x-signature-ed25519")
  );
  if (!ok) return res.status(401).json({ ok: false, error: "invalid_discord_signature" });
  const parsed = JSON.parse(rawBody.toString("utf8")) as { type?: number };
  if (parsed.type === 1) return res.json({ type: 1 });
  return res.status(202).json({ ok: true, channel: "discord", queued: false });
}));
