import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { Pool, type PoolClient } from "pg";
import { type TenantRequest } from "./tenantAuth.js";
import { requireIdentity } from "./identityAuth.js";
import { createPgPool } from "./dbConfig.js";
import {
  CONNECTOR_COMMANDS,
  CONNECTOR_LIMITS,
  PLAN_CONNECTOR_SCOPES,
  isConnectorCommand,
  isConnectorScope,
  planAllowsScope,
  validateConnectorArgs,
  type ConnectorPlanCode,
  type ConnectorScope,
} from "./connectorPolicy.js";
import {
  checkConnectorRateLimit,
  connectorCommandQueue,
  connectorResultQueue,
  consumeConnectorLease,
  consumeResultToken,
  getConnectorBreaker,
  getStoredResult,
  hashConnectorToken,
  issueConnectorLease,
  registerResultToken,
  setStoredResult,
  type ConnectorCommandJob,
  type ConnectorResultJob,
} from "./connectorQueue.js";

function asyncRoute(handler: (req: TenantRequest, res: Response) => Promise<unknown>) {
  return (req: Request, res: Response) => {
    Promise.resolve(handler(req as TenantRequest, res)).catch((err) => {
      console.error("[connectors] handler failed", err);
      if (!res.headersSent) {
        res.status(500).json({ ok: false, error: "internal_error" });
      }
    });
  };
}

function tokenRoute(handler: (req: Request, res: Response) => Promise<unknown>) {
  return (req: Request, res: Response) => {
    Promise.resolve(handler(req, res)).catch((err) => {
      console.error("[connectors] token handler failed", err);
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

async function withTenantDb<T>(tenantId: string, fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const value = await fn(client);
    await client.query("COMMIT");
    return value;
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

interface SubscriptionRow {
  plan_code: string;
  status: string;
}

async function loadSubscription(tenantId: string): Promise<SubscriptionRow | null> {
  return withTenantDb(tenantId, async (client) => {
    const res = await client.query<SubscriptionRow>(
      "SELECT plan_code, status FROM public.tenant_subscriptions WHERE tenant_id = $1::uuid",
      [tenantId]
    );
    return res.rows[0] ?? null;
  });
}

function activeSubscription(sub: SubscriptionRow | null): sub is SubscriptionRow {
  return Boolean(sub && ["trialing", "active"].includes(sub.status));
}

async function audit(
  tenantId: string,
  action: string,
  resourceType: string,
  resourceId: string,
  payload: Record<string, unknown>
): Promise<void> {
  await withTenantDb(tenantId, async (client) => {
    await client.query(
      `INSERT INTO public.audit_logs
         (tenant_id, actor_type, actor_id, action, resource_type, resource_id, payload)
       VALUES ($1::uuid, 'system', $2, $3, $4, $5, $6::jsonb)`,
      [
        tenantId,
        `tenant:${tenantId}`,
        action,
        resourceType,
        resourceId,
        JSON.stringify(payload),
      ]
    );
  });
}

export const connectorRouter = Router();

connectorRouter.get("/api/connectors/policy", requireIdentity, asyncRoute(async (req, res) => {
  const tenantId = req.tenantId!;
  const sub = await loadSubscription(tenantId);
  if (!activeSubscription(sub)) {
    return res.status(402).json({ ok: false, error: "subscription_inactive" });
  }
  const scopes = [...(PLAN_CONNECTOR_SCOPES[sub.plan_code as ConnectorPlanCode] ?? [])];
  const commands = Object.entries(CONNECTOR_COMMANDS)
    .filter(([, policy]) => scopes.includes(policy.scope))
    .map(([command, policy]) => ({ command, scope: policy.scope }));
  return res.json({ ok: true, plan_code: sub.plan_code, scopes, commands });
}));

connectorRouter.post("/api/connectors/lease", requireIdentity, asyncRoute(async (req, res) => {
  const tenantId = req.tenantId!;
  const sub = await loadSubscription(tenantId);
  if (!activeSubscription(sub)) {
    return res.status(402).json({ ok: false, error: "subscription_inactive" });
  }

  const requested = req.body?.scopes;
  let scopes: ConnectorScope[];
  if (requested === undefined || requested === null || (Array.isArray(requested) && requested.length === 0)) {
    scopes = [...(PLAN_CONNECTOR_SCOPES[sub.plan_code as ConnectorPlanCode] ?? [])];
  } else if (!Array.isArray(requested) || !requested.every(isConnectorScope)) {
    return res.status(400).json({ ok: false, error: "invalid_scope" });
  } else {
    scopes = [...new Set(requested as ConnectorScope[])];
  }

  if (scopes.length === 0 || scopes.some((scope) => !planAllowsScope(sub.plan_code, scope))) {
    return res.status(403).json({ ok: false, error: "scope_not_entitled" });
  }

  const leaseId = crypto.randomUUID();
  const leaseToken = crypto.randomBytes(32).toString("base64url");
  const expiresAt = new Date(Date.now() + CONNECTOR_LIMITS.leaseTtlSeconds * 1000).toISOString();
  const issued = await issueConnectorLease(leaseId, {
    tenant_id: tenantId,
    scopes,
    plan_code: sub.plan_code,
    token_hash: hashConnectorToken(leaseToken),
    expires_at: expiresAt,
  });
  if (!issued) {
    return res.status(503).json({ ok: false, error: "lease_issue_failed" });
  }

  await audit(tenantId, "connector.lease.issued", "connector_lease", leaseId, {
    scopes,
    plan_code: sub.plan_code,
    expires_at: expiresAt,
  });

  return res.status(201).json({
    ok: true,
    lease_id: leaseId,
    lease_token: leaseToken,
    scopes,
    plan_code: sub.plan_code,
    expires_at: expiresAt,
  });
}));

connectorRouter.post("/api/connectors/commands", requireIdentity, asyncRoute(async (req, res) => {
  const tenantId = req.tenantId!;
  const leaseId = String(req.body?.lease_id || "");
  const leaseToken = String(req.body?.lease_token || "");
  if (!leaseId || !leaseToken) {
    return res.status(400).json({ ok: false, error: "missing_lease" });
  }

  const command = req.body?.command;
  if (!isConnectorCommand(command)) {
    return res.status(400).json({ ok: false, error: "invalid_command" });
  }
  const args = validateConnectorArgs(command, req.body?.args);
  if (!args) {
    return res.status(400).json({ ok: false, error: "invalid_args" });
  }
  const scope = CONNECTOR_COMMANDS[command].scope;

  const breaker = await getConnectorBreaker(tenantId);
  if (breaker.open) {
    return res.status(503).json({
      ok: false,
      error: "connector_circuit_open",
      retry_after_seconds: breaker.retry_after_seconds,
    });
  }

  const sub = await loadSubscription(tenantId);
  if (!activeSubscription(sub)) {
    return res.status(402).json({ ok: false, error: "subscription_inactive" });
  }
  if (!planAllowsScope(sub.plan_code, scope)) {
    return res.status(403).json({ ok: false, error: "scope_not_entitled" });
  }

  if (!(await checkConnectorRateLimit(tenantId))) {
    return res.status(429).json({ ok: false, error: "connector_rate_limited" });
  }

  const lease = await consumeConnectorLease(tenantId, leaseId, leaseToken);
  if (!lease) {
    return res.status(403).json({ ok: false, error: "invalid_or_consumed_lease" });
  }
  if (!lease.scopes.includes(scope) || !planAllowsScope(lease.plan_code, scope)) {
    return res.status(403).json({ ok: false, error: "scope_not_entitled" });
  }

  const jobId = crypto.randomUUID();
  const resultToken = crypto.randomBytes(32).toString("base64url");
  const resultExpiresAt = new Date(Date.now() + CONNECTOR_LIMITS.resultTtlSeconds * 1000).toISOString();
  const registered = await registerResultToken(jobId, {
    tenant_id: tenantId,
    lease_id: leaseId,
    command,
    token_hash: hashConnectorToken(resultToken),
    expires_at: resultExpiresAt,
  });
  if (!registered) {
    return res.status(503).json({ ok: false, error: "result_registration_failed" });
  }

  const payload: ConnectorCommandJob = {
    job_id: jobId,
    tenant_id: tenantId,
    lease_id: leaseId,
    command,
    args,
    scope,
    result_token: resultToken,
    timeout_ms: CONNECTOR_LIMITS.commandTimeoutMs,
    max_output_bytes: CONNECTOR_LIMITS.maxOutputBytes,
    enqueued_at: new Date().toISOString(),
  };

  await connectorCommandQueue.add("connector.command", payload, {
    jobId: `cmd-${jobId}`,
    attempts: 1,
    removeOnComplete: 200,
    removeOnFail: 200,
  });

  await audit(tenantId, "connector.command.dispatched", "connector_command", jobId, {
    command,
    scope,
    lease_id: leaseId,
    result_token_hash: hashConnectorToken(resultToken),
  });

  return res.status(202).json({
    ok: true,
    job_id: jobId,
    result_token: resultToken,
    queue: "sifi-commands",
    lease_consumed: true,
  });
}));

connectorRouter.post("/api/connectors/results", tokenRoute(async (req, res) => {
  const jobId = String(req.body?.job_id || "");
  const resultToken = String(req.body?.result_token || "");
  if (!jobId || !resultToken) {
    return res.status(400).json({ ok: false, error: "missing_result_token" });
  }

  const record = await consumeResultToken(jobId, resultToken);
  if (!record) {
    return res.status(403).json({ ok: false, error: "invalid_or_consumed_result_token" });
  }

  const stdout = String(req.body?.stdout ?? req.body?.output ?? "").slice(0, CONNECTOR_LIMITS.maxOutputBytes);
  const stderr = String(req.body?.stderr ?? "").slice(0, CONNECTOR_LIMITS.maxOutputBytes);
  const result: ConnectorResultJob = {
    job_id: jobId,
    tenant_id: record.tenant_id,
    lease_id: record.lease_id,
    command: record.command,
    ok: req.body?.ok === true,
    exit_code: typeof req.body?.exit_code === "number" ? req.body.exit_code : null,
    stdout,
    stderr,
    truncated: Boolean(req.body?.truncated) || stdout.length >= CONNECTOR_LIMITS.maxOutputBytes,
    duration_ms: Number(req.body?.duration_ms) || 0,
    stored_at: new Date().toISOString(),
  };

  await connectorResultQueue.add("connector.result", result, {
    jobId: `res-${jobId}`,
    attempts: 1,
    removeOnComplete: 200,
    removeOnFail: 200,
  });
  await setStoredResult(jobId, record.tenant_id, result);
  await audit(record.tenant_id, "connector.result.accepted", "connector_command", jobId, {
    ok: result.ok,
    exit_code: result.exit_code,
    stdout_bytes: stdout.length,
    stderr_bytes: stderr.length,
  });

  return res.status(202).json({ ok: true, job_id: jobId, queue: "sifi-command-results" });
}));

connectorRouter.get("/api/connectors/results/:jobId", requireIdentity, asyncRoute(async (req, res) => {
  const jobId = String(req.params.jobId || "");
  const result = await getStoredResult(jobId, req.tenantId!);
  if (!result) {
    return res.status(404).json({ ok: false, error: "result_not_ready" });
  }
  return res.json({ ok: true, result });
}));
