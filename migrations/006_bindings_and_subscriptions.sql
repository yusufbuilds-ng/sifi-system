CREATE TABLE IF NOT EXISTS public.channel_bindings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  channel_type text NOT NULL CHECK (channel_type IN ('telegram', 'slack', 'discord', 'whatsapp')),
  external_chat_id text NOT NULL,
  external_user_id text,
  link_code text UNIQUE,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'revoked')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_channel_bindings_active_chat
  ON public.channel_bindings (channel_type, external_chat_id)
  WHERE status = 'active';

CREATE TABLE IF NOT EXISTS public.tenant_subscriptions (
  tenant_id uuid PRIMARY KEY,
  plan_code text NOT NULL DEFAULT 'starter' CHECK (plan_code IN ('starter', 'growth', 'scale')),
  status text NOT NULL DEFAULT 'trialing' CHECK (status IN ('trialing', 'active', 'past_due', 'canceled')),
  max_channels int NOT NULL DEFAULT 2,
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.channel_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_subscriptions ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS channel_bindings_tenant_isolation ON public.channel_bindings;
CREATE POLICY channel_bindings_tenant_isolation ON public.channel_bindings
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_subscriptions_tenant_isolation ON public.tenant_subscriptions;
CREATE POLICY tenant_subscriptions_tenant_isolation ON public.tenant_subscriptions
  USING (tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id::text = current_setting('app.tenant_id', true));
