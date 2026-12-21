BEGIN;

ALTER TABLE public.tenant_subscriptions
  ADD COLUMN IF NOT EXISTS stripe_customer_id text,
  ADD COLUMN IF NOT EXISTS stripe_subscription_id text,
  ADD COLUMN IF NOT EXISTS stripe_price_id text,
  ADD COLUMN IF NOT EXISTS current_period_end timestamptz,
  ADD COLUMN IF NOT EXISTS cancel_at_period_end boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS last_billing_event_at timestamptz;

CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_subscriptions_stripe_customer
  ON public.tenant_subscriptions (stripe_customer_id)
  WHERE stripe_customer_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.billing_webhook_events (
  event_id text PRIMARY KEY,
  tenant_id uuid,
  event_type text NOT NULL,
  processed_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.billing_webhook_events ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS billing_webhook_events_tenant_isolation ON public.billing_webhook_events;
CREATE POLICY billing_webhook_events_tenant_isolation ON public.billing_webhook_events
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

CREATE OR REPLACE FUNCTION public.resolve_identity_tenant(
  p_subject text,
  p_email text,
  p_provider text
)
RETURNS TABLE (tenant_id uuid, role text, email text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  SELECT u.tenant_id, u.role, u.email
  FROM public.tenant_users u
  WHERE
    (p_subject <> '' AND u.subject_id = p_subject)
    OR (p_email <> '' AND lower(u.email) = lower(p_email))
  ORDER BY CASE WHEN p_subject <> '' AND u.subject_id = p_subject THEN 0 ELSE 1 END
  LIMIT 1;
END;
$$;

CREATE OR REPLACE FUNCTION public.resolve_dev_tenant(p_tenant_id uuid)
RETURNS TABLE (tenant_id uuid, role text, email text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  SELECT u.tenant_id, u.role, u.email
  FROM public.tenant_users u
  WHERE u.tenant_id = p_tenant_id
  ORDER BY CASE u.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END
  LIMIT 1;
END;
$$;

CREATE OR REPLACE FUNCTION public.record_billing_event(
  p_event_id text,
  p_tenant_id uuid,
  p_event_type text
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO public.billing_webhook_events (event_id, tenant_id, event_type)
  VALUES (p_event_id, p_tenant_id, p_event_type)
  ON CONFLICT DO NOTHING;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION public.find_tenant_by_stripe_customer(p_customer_id text)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_tenant_id uuid;
BEGIN
  SELECT tenant_id INTO v_tenant_id
  FROM public.tenant_subscriptions
  WHERE stripe_customer_id = p_customer_id
  LIMIT 1;
  RETURN v_tenant_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.sync_billing_subscription(
  p_tenant_id uuid,
  p_plan_code text,
  p_status text,
  p_customer_id text,
  p_subscription_id text,
  p_price_id text,
  p_period_end timestamptz,
  p_cancel_at_period_end boolean
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO public.tenant_subscriptions (
    tenant_id, plan_code, status, max_channels, stripe_customer_id,
    stripe_subscription_id, stripe_price_id, current_period_end,
    cancel_at_period_end, last_billing_event_at
  )
  VALUES (
    p_tenant_id, p_plan_code, p_status,
    CASE p_plan_code WHEN 'growth' THEN 3 WHEN 'scale' THEN 5 ELSE 1 END,
    p_customer_id, p_subscription_id, p_price_id, p_period_end,
    p_cancel_at_period_end, now()
  )
  ON CONFLICT (tenant_id) DO UPDATE SET
    plan_code = EXCLUDED.plan_code,
    status = EXCLUDED.status,
    max_channels = EXCLUDED.max_channels,
    stripe_customer_id = COALESCE(EXCLUDED.stripe_customer_id, public.tenant_subscriptions.stripe_customer_id),
    stripe_subscription_id = COALESCE(EXCLUDED.stripe_subscription_id, public.tenant_subscriptions.stripe_subscription_id),
    stripe_price_id = COALESCE(EXCLUDED.stripe_price_id, public.tenant_subscriptions.stripe_price_id),
    current_period_end = COALESCE(EXCLUDED.current_period_end, public.tenant_subscriptions.current_period_end),
    cancel_at_period_end = EXCLUDED.cancel_at_period_end,
    last_billing_event_at = now(),
    updated_at = now();
END;
$$;

DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT rolname FROM pg_roles
           WHERE rolcanlogin AND (rolname ~ '^sifi_ing' OR rolname = 'sifi_node')
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.resolve_identity_tenant(text, text, text) TO %I', r.rolname);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.resolve_dev_tenant(uuid) TO %I', r.rolname);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.record_billing_event(text, uuid, text) TO %I', r.rolname);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.find_tenant_by_stripe_customer(text) TO %I', r.rolname);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.sync_billing_subscription(uuid, text, text, text, text, text, timestamptz, boolean) TO %I', r.rolname);
    EXECUTE format('GRANT SELECT ON public.billing_webhook_events TO %I', r.rolname);
  END LOOP;
END $$;

COMMIT;
