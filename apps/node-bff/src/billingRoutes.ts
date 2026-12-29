import { requireAdmin } from "./rbac.js";
import crypto from "node:crypto";
import { Router, type Request, type Response } from "express";
import { Pool } from "pg";
import { requireIdentity, type IdentityRequest } from "./identityAuth.js";
import { createPgPool } from "./dbConfig.js";
import { isPlanCode, type PlanCode } from "./planPolicy.js";

const STRIPE_API = "https://api.stripe.com/v1";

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
  });
  return pool;
}

function envValue(name: string): string {
  return String(process.env[name] || "").trim();
}

class BillingError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

function appBaseUrl(): string {
  const v = envValue("APP_BASE_URL");
  if (!v) throw new Error("Missing required env: APP_BASE_URL");
  return v;
}

function priceForPlan(plan: PlanCode): string {
  return envValue(`STRIPE_PRICE_${plan.toUpperCase()}`);
}

function planForPrice(priceId: string): PlanCode | null {
  if (!priceId) return null;
  for (const plan of ["starter", "growth", "scale"] as PlanCode[]) {
    if (priceForPlan(plan) === priceId) return plan;
  }
  return null;
}

async function stripeRequest(path: string, body: Record<string, string>): Promise<Record<string, unknown>> {
  const key = envValue("STRIPE_SECRET_KEY");
  if (!key) throw new BillingError(503, "billing_not_configured");
  const response = await fetch(`${STRIPE_API}/${path}`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${key}`,
      "Content-Type": "application/x-www-form-urlencoded",
      "Idempotency-Key": crypto.randomUUID(),
    },
    body: new URLSearchParams(body).toString(),
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) throw new BillingError(502, "billing_provider_error");
  return (await response.json()) as Record<string, unknown>;
}

interface SubscriptionRow {
  stripe_customer_id: string | null;
  stripe_subscription_id: string | null;
  stripe_price_id: string | null;
  current_period_end: Date | null;
  cancel_at_period_end: boolean;
}

async function loadBillingRow(tenantId: string): Promise<SubscriptionRow | null> {
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const result = await client.query<SubscriptionRow>(
      `SELECT stripe_customer_id, stripe_subscription_id, stripe_price_id,
              current_period_end, cancel_at_period_end
       FROM public.tenant_subscriptions WHERE tenant_id = $1::uuid`,
      [tenantId]
    );
    await client.query("COMMIT");
    return result.rows[0] ?? null;
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

async function setCustomerId(tenantId: string, customerId: string): Promise<void> {
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await client.query(
      "UPDATE public.tenant_subscriptions SET stripe_customer_id = $2, updated_at = now() WHERE tenant_id = $1::uuid",
      [tenantId, customerId]
    );
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

async function ensureCustomer(tenantId: string, email: string): Promise<string> {
  const row = await loadBillingRow(tenantId);
  if (row?.stripe_customer_id) return row.stripe_customer_id;
  const customer = await stripeRequest("customers", {
    email,
    "metadata[tenant_id]": tenantId,
  });
  const customerId = String(customer.id || "");
  if (!customerId) throw new BillingError(502, "billing_provider_error");
  await setCustomerId(tenantId, customerId);
  return customerId;
}

function asyncRoute(handler: (req: IdentityRequest, res: Response) => Promise<unknown>) {
  return (req: Request, res: Response) => {
    Promise.resolve(handler(req as IdentityRequest, res)).catch((err: unknown) => {
      const status = err instanceof BillingError ? err.status : 500;
      const code = err instanceof BillingError ? err.code : "internal_error";
      if (!(err instanceof BillingError)) console.error("[billing] handler failed", err);
      if (!res.headersSent) return res.status(status).json({ ok: false, error: code });
      return undefined;
    });
  };
}

export const billingRouter = Router();

billingRouter.get("/api/billing/status", requireIdentity, requireAdmin, asyncRoute(async (req, res) => {
  const tenantId = req.tenantId!;
  const client = await getPool().connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    const result = await client.query<{
      plan_code: string;
      status: string;
      max_channels: number;
      stripe_customer_id: string | null;
      stripe_subscription_id: string | null;
      current_period_end: Date | null;
      cancel_at_period_end: boolean;
    }>(
      `SELECT plan_code, status, max_channels, stripe_customer_id, stripe_subscription_id,
              current_period_end, cancel_at_period_end
       FROM public.tenant_subscriptions WHERE tenant_id = $1::uuid`,
      [tenantId]
    );
    await client.query("COMMIT");
    const row = result.rows[0];
    if (!row) return res.status(404).json({ ok: false, error: "subscription_not_found" });
    return res.json({
      ok: true,
      plan_code: row.plan_code,
      status: row.status,
      max_channels: row.max_channels,
      customer_ready: Boolean(row.stripe_customer_id),
      subscription_id: row.stripe_subscription_id,
      current_period_end: row.current_period_end,
      cancel_at_period_end: row.cancel_at_period_end,
      provider: "stripe",
    });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}));

billingRouter.post("/api/billing/checkout", requireIdentity, requireAdmin, asyncRoute(async (req, res) => {
  const tenantId = req.tenantId!;
  const requestedPlan = String(req.body?.plan_code || "");
  if (!isPlanCode(requestedPlan)) {
    return res.status(400).json({ ok: false, error: "invalid_plan_code" });
  }
  const priceId = priceForPlan(requestedPlan);
  if (!priceId) throw new BillingError(503, "billing_not_configured");
  const customerId = await ensureCustomer(tenantId, req.identity?.email || "");
  const session = await stripeRequest("checkout/sessions", {
    mode: "subscription",
    customer: customerId,
    "line_items[0][price]": priceId,
    "line_items[0][quantity]": "1",
    success_url: `${appBaseUrl()}/?billing=success`,
    cancel_url: `${appBaseUrl()}/?billing=cancel`,
    "metadata[tenant_id]": tenantId,
    "metadata[plan_code]": requestedPlan,
    "subscription_data[metadata[tenant_id]]": tenantId,
    "subscription_data[metadata[plan_code]]": requestedPlan,
  });
  const url = String(session.url || "");
  if (!url) throw new BillingError(502, "billing_provider_error");
  return res.json({ ok: true, url });
}));

billingRouter.post("/api/billing/portal", requireIdentity, requireAdmin, asyncRoute(async (req, res) => {
  const tenantId = req.tenantId!;
  const row = await loadBillingRow(tenantId);
  if (!row?.stripe_customer_id) return res.status(409).json({ ok: false, error: "billing_not_ready" });
  const session = await stripeRequest("billing_portal/sessions", {
    customer: row.stripe_customer_id,
    return_url: `${appBaseUrl()}/?billing=portal`,
  });
  const url = String(session.url || "");
  if (!url) throw new BillingError(502, "billing_provider_error");
  return res.json({ ok: true, url });
}));

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" ? value as Record<string, unknown> : {};
}

interface StripeEvent {
  id?: string;
  type?: string;
  data?: { object?: Record<string, unknown> };
}

function eventObject(event: StripeEvent): Record<string, unknown> {
  return asRecord(event.data?.object);
}

function eventMetadata(event: StripeEvent): Record<string, string> {
  const metadata = asRecord(eventObject(event).metadata);
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(metadata)) {
    if (typeof value === "string") result[key] = value;
  }
  return result;
}

async function claimBillingEvent(eventId: string, tenantId: string | null, eventType: string): Promise<boolean> {
  const result = await getPool().query<{ record_billing_event: boolean }>(
    "SELECT public.record_billing_event($1, $2::uuid, $3) AS record_billing_event",
    [eventId, tenantId, eventType]
  );
  return Boolean(result.rows[0]?.record_billing_event);
}

async function findTenantByCustomer(customerId: string): Promise<string | null> {
  if (!customerId) return null;
  const result = await getPool().query<{ find_tenant_by_stripe_customer: string | null }>(
    "SELECT public.find_tenant_by_stripe_customer($1) AS find_tenant_by_stripe_customer",
    [customerId]
  );
  return result.rows[0]?.find_tenant_by_stripe_customer ?? null;
}

function normalizeStatus(status: string): "trialing" | "active" | "past_due" | "canceled" {
  if (status === "trialing") return "trialing";
  if (status === "active") return "active";
  if (["past_due", "unpaid", "incomplete"].includes(status)) return "past_due";
  return "canceled";
}

function periodEnd(value: unknown): Date | null {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  return new Date(value * 1000);
}

async function syncSubscription(
  tenantId: string,
  planCode: PlanCode,
  status: "trialing" | "active" | "past_due" | "canceled",
  customerId: string,
  subscriptionId: string,
  priceId: string,
  end: Date | null,
  cancelAtPeriodEnd: boolean
): Promise<void> {
  await getPool().query(
    `SELECT public.sync_billing_subscription($1::uuid, $2, $3, $4, $5, $6, $7, $8)`,
    [
      tenantId,
      planCode,
      status,
      customerId || null,
      subscriptionId || null,
      priceId || null,
      end,
      cancelAtPeriodEnd,
    ]
  );
}

async function resolveEventTenant(event: StripeEvent): Promise<string | null> {
  const object = eventObject(event);
  const metadata = eventMetadata(event);
  const fromMetadata = metadata.tenant_id || "";
  if (fromMetadata) return fromMetadata;
  const clientReferenceId = typeof object.client_reference_id === "string" ? object.client_reference_id : "";
  if (clientReferenceId) return clientReferenceId;
  const customerId = typeof object.customer === "string"
    ? object.customer
    : asRecord(object.customer).id;
  return findTenantByCustomer(typeof customerId === "string" ? customerId : "");
}

async function processSubscriptionEvent(event: StripeEvent, tenantId: string): Promise<void> {
  const object = eventObject(event);
  const metadata = eventMetadata(event);
  const items = asRecord(object.items);
  const data = Array.isArray(items.data) ? items.data : [];
  const firstItem = asRecord(data[0]);
  const price = asRecord(firstItem.price);
  const priceId = typeof price.id === "string" ? price.id : "";
  const planFromMetadata = metadata.plan_code || "";
  const plan = planForPrice(priceId) || (isPlanCode(planFromMetadata) ? planFromMetadata : null);
  if (!plan) return;
  const status = normalizeStatus(typeof object.status === "string" ? object.status : "");
  const customerId = typeof object.customer === "string"
    ? object.customer
    : String(asRecord(object.customer).id || "");
  const subscriptionId = typeof object.id === "string" ? object.id : "";
  await syncSubscription(
    tenantId,
    plan,
    status,
    customerId,
    subscriptionId,
    priceId,
    periodEnd(object.current_period_end),
    object.cancel_at_period_end === true
  );
}

async function processEvent(event: StripeEvent): Promise<void> {
  const type = String(event.type || "");
  const object = eventObject(event);
  const metadata = eventMetadata(event);
  const tenantId = await resolveEventTenant(event);

  if (type === "checkout.session.completed" && tenantId) {
    const planFromMetadata = metadata.plan_code || "";
    const plan = isPlanCode(planFromMetadata) ? planFromMetadata : "starter";
    const customerId = typeof object.customer === "string"
      ? object.customer
      : String(asRecord(object.customer).id || "");
    const subscriptionId = typeof object.subscription === "string"
      ? object.subscription
      : String(asRecord(object.subscription).id || "");
    await syncSubscription(
      tenantId,
      plan,
      "trialing",
      customerId,
      subscriptionId,
      "",
      null,
      false
    );
    return;
  }

  if (type.startsWith("customer.subscription.") && tenantId) {
    await processSubscriptionEvent(event, tenantId);
    return;
  }

  if (type === "invoice.payment_failed" && tenantId) {
    const current = await getPool().query<{
      plan_code: string;
      stripe_customer_id: string | null;
      stripe_subscription_id: string | null;
      stripe_price_id: string | null;
    }>(
      `SELECT plan_code, stripe_customer_id, stripe_subscription_id, stripe_price_id
       FROM public.tenant_subscriptions WHERE tenant_id = $1::uuid`,
      [tenantId]
    );
    const row = current.rows[0];
    if (!row) return;
    const plan = isPlanCode(row.plan_code) ? row.plan_code : "starter";
    const subscriptionId = typeof object.subscription === "string"
      ? object.subscription
      : String(asRecord(object.subscription).id || "");
    await syncSubscription(
      tenantId,
      plan,
      "past_due",
      row.stripe_customer_id || "",
      subscriptionId || row.stripe_subscription_id || "",
      row.stripe_price_id || "",
      null,
      false
    );
  }
}

function verifyStripeSignature(raw: Buffer, header: string): boolean {
  const secret = envValue("STRIPE_WEBHOOK_SECRET");
  if (!secret || !header || !raw.length) return false;
  const entries = header
    .split(",")
    .map((part) => {
      const index = part.indexOf("=");
      return index < 0 ? ["", ""] : [part.slice(0, index).trim(), part.slice(index + 1).trim()];
    })
    .filter(([key]) => key === "t" || key === "v1");
  const timestamp = entries.find(([key]) => key === "t")?.[1] || "";
  const signatures = entries.filter(([key]) => key === "v1").map(([, value]) => value);
  const seconds = Number(timestamp);
  if (!timestamp || !Number.isFinite(seconds) || Math.abs(Date.now() / 1000 - seconds) > 300) return false;
  const expected = crypto.createHmac("sha256", secret).update(`${timestamp}.`).update(raw).digest("hex");
  const expectedBuffer = Buffer.from(expected);
  return signatures.some((signature) => {
    const supplied = Buffer.from(signature);
    return supplied.length === expectedBuffer.length && crypto.timingSafeEqual(supplied, expectedBuffer);
  });
}

export const stripeWebhookRouter = Router();

stripeWebhookRouter.post("/webhooks/stripe", async (req, res) => {
  const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.from("");
  if (!verifyStripeSignature(raw, req.header("stripe-signature") || "")) {
    return res.status(401).json({ ok: false, error: "invalid_signature" });
  }

  let event: StripeEvent;
  try {
    event = JSON.parse(raw.toString("utf8")) as StripeEvent;
  } catch {
    return res.status(400).json({ ok: false, error: "invalid_payload" });
  }

  const eventId = String(event.id || "");
  const eventType = String(event.type || "");
  if (!eventId || !eventType) return res.status(400).json({ ok: false, error: "invalid_payload" });

  try {
    const tenantId = await resolveEventTenant(event);
    const firstSeen = await claimBillingEvent(eventId, tenantId, eventType);
    if (!firstSeen) return res.json({ ok: true, deduped: true, event_id: eventId });
    await processEvent(event);
    return res.json({ ok: true, event_id: eventId });
  } catch (err) {
    console.error("[stripe] webhook processing failed", err);
    return res.status(500).json({ ok: false, error: "webhook_processing_failed" });
  }
});
