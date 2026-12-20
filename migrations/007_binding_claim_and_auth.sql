ALTER TABLE public.channel_bindings
  ADD COLUMN IF NOT EXISTS expires_at timestamptz NOT NULL DEFAULT (now() + interval '24 hours'),
  ADD COLUMN IF NOT EXISTS claimed_at timestamptz;

UPDATE public.tenant_subscriptions
SET max_channels = CASE plan_code
  WHEN 'starter' THEN 1
  WHEN 'growth' THEN 3
  WHEN 'scale' THEN 5
  ELSE 1
END
WHERE max_channels NOT IN (1, 3, 5);

ALTER TABLE public.tenant_subscriptions
  DROP CONSTRAINT IF EXISTS tenant_subscriptions_max_channels_check;

ALTER TABLE public.tenant_subscriptions
  ADD CONSTRAINT tenant_subscriptions_max_channels_check
  CHECK (max_channels IN (1, 3, 5));

CREATE OR REPLACE FUNCTION public.claim_channel_binding(
  p_link_code text,
  p_channel_type text,
  p_external_chat_id text,
  p_external_user_id text
)
RETURNS TABLE (binding_id uuid, tenant_id uuid, status text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_row public.channel_bindings%ROWTYPE;
  v_sub public.tenant_subscriptions%ROWTYPE;
  v_active_count int;
BEGIN
  SELECT * INTO v_row
  FROM public.channel_bindings
  WHERE link_code = p_link_code
    AND status = 'pending'
    AND expires_at > now()
    AND channel_type = p_channel_type
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN;
  END IF;

  SELECT * INTO v_sub
  FROM public.tenant_subscriptions
  WHERE tenant_id = v_row.tenant_id;

  IF NOT FOUND OR v_sub.status NOT IN ('trialing', 'active') THEN
    RETURN;
  END IF;

  SELECT count(*) INTO v_active_count
  FROM public.channel_bindings
  WHERE tenant_id = v_row.tenant_id
    AND status = 'active';

  IF v_active_count >= v_sub.max_channels THEN
    RAISE EXCEPTION 'channel_quota_exceeded' USING ERRCODE = 'P0001';
  END IF;

  UPDATE public.channel_bindings
  SET external_chat_id = p_external_chat_id,
      external_user_id = p_external_user_id,
      status = 'active',
      claimed_at = now()
  WHERE id = v_row.id
  RETURNING id, tenant_id, status INTO binding_id, tenant_id, status;

  RETURN NEXT;
END;
$$;

REVOKE ALL ON FUNCTION public.claim_channel_binding(text, text, text, text) FROM PUBLIC;
