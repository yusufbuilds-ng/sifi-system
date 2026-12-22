BEGIN;
-- Idempotent: safe to re-run. Resolves active Discord binding + tenant subscription context.

CREATE OR REPLACE FUNCTION public.resolve_discord_channel_context(p_external_chat_id text)
RETURNS TABLE (
  tenant_id uuid,
  channel_connection_id uuid,
  plan_code text,
  subscription_status text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  SELECT b.tenant_id, c.id, s.plan_code, s.status
  INTO tenant_id, channel_connection_id, plan_code, subscription_status
  FROM public.channel_bindings b
  JOIN public.channel_connections c
    ON c.tenant_id = b.tenant_id
   AND c.channel_type = 'discord'
   AND c.is_active = true
  JOIN public.tenant_subscriptions s
    ON s.tenant_id = b.tenant_id
  WHERE b.channel_type = 'discord'
    AND b.external_chat_id = p_external_chat_id
    AND b.status = 'active'
  ORDER BY b.created_at DESC
  LIMIT 1;

  IF NOT FOUND THEN
    RETURN;
  END IF;

  RETURN NEXT;
END;
$$;

REVOKE ALL ON FUNCTION public.resolve_discord_channel_context(text) FROM PUBLIC;

DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT rolname FROM pg_roles
            WHERE rolcanlogin AND (rolname ~ '^sifi_ing' OR rolname = 'sifi_node')
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.resolve_discord_channel_context(text) TO %I', r.rolname);
  END LOOP;
END $$;

COMMIT;
