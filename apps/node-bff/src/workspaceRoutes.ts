import {displayText} from "./operator.js";
import { canAdmin, requireAdmin } from "./rbac.js";
import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import type { TenantRequest } from "./tenantAuth.js";
import { requireIdentity } from "./identityAuth.js";
import { claimEventDedup, extractLinkCode, inboundQueue } from "./ingressQueue.js";
import { channelAllowedForPlan, isPlanCode, planChannelLimit } from "./planPolicy.js";
import { createPgPool } from "./dbConfig.js";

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

export const workspaceRouter = Router();

workspaceRouter.get("/api/workspace", requireIdentity, asyncRoute(async (req: TenantRequest, res) => {
  if (!canAdmin(req)) return res.json({ok:true, tenant_id:req.tenantId});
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

workspaceRouter.get("/api/telemetry/tool-runs", requireIdentity, requireAdmin, asyncRoute(async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const limitRaw = Number(req.query?.limit ?? 20);
  const limit = Number.isFinite(limitRaw) ? Math.min(100, Math.max(1, Math.trunc(limitRaw))) : 20;
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const r = await client.query(
      `SELECT id, tool_name, status, latency_ms, created_at
       FROM public.tool_runs
       WHERE tenant_id = $1::uuid
       ORDER BY created_at DESC
       LIMIT $2`,
      [tenantId, limit]
    );
    await client.query("COMMIT");
    return res.json({ ok: true, tool_runs: r.rows.map(row=>({...row,tool_name:displayText(row.tool_name)})) });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

workspaceRouter.get("/api/telemetry/memory", requireIdentity, requireAdmin, asyncRoute(async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const limitRaw = Number(req.query?.limit ?? 20);
  const limit = Number.isFinite(limitRaw) ? Math.min(100, Math.max(1, Math.trunc(limitRaw))) : 20;
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const r = await client.query(
      `SELECT id, tier, memory_key, created_at, updated_at
       FROM public.memories
       WHERE tenant_id = $1::uuid
       ORDER BY created_at DESC
       LIMIT $2`,
      [tenantId, limit]
    );
    await client.query("COMMIT");
    return res.json({ ok: true, memories: r.rows.map(({id,tier,created_at})=>({id,tier,created_at})) });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

workspaceRouter.post("/api/bindings/code", requireIdentity, requireAdmin, asyncRoute(async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const channelType = String(req.body?.channel_type || "");
  if (!["telegram", "slack", "discord"].includes(channelType)) {
    return res.status(400).json({ ok: false, error: "invalid_channel_type" });
  }
  const client = await getPool().connect();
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

workspaceRouter.post("/api/bindings/revoke", requireIdentity, requireAdmin, asyncRoute(async (req: TenantRequest, res) => {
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

workspaceRouter.post("/api/subscription/plan", requireIdentity, requireAdmin, asyncRoute(async (req: TenantRequest, res) => {
  const tenantId = req.tenantId!;
  const planCode = String(req.body?.plan_code || "") as "starter" | "growth" | "scale";
  if (!isPlanCode(planCode)) {
    return res.status(400).json({ ok: false, error: "invalid_plan_code" });
  }
  const maxChannels = planChannelLimit(planCode);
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
