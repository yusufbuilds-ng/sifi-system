ALTER TABLE public.channel_connections
  ADD COLUMN IF NOT EXISTS webhook_secret_hash text;

CREATE UNIQUE INDEX IF NOT EXISTS uq_channel_connections_tg_secret_hash
  ON public.channel_connections (webhook_secret_hash)
  WHERE channel_type = 'telegram' AND revoked_at IS NULL AND webhook_secret_hash IS NOT NULL;

CREATE OR REPLACE FUNCTION public.resolve_telegram_connection_by_secret(p_secret_hash text)
RETURNS TABLE (connection_id uuid, tenant_id uuid, is_active boolean)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT cc.id, cc.tenant_id, cc.is_active
  FROM public.channel_connections cc
  WHERE cc.channel_type = 'telegram'
    AND cc.revoked_at IS NULL
    AND cc.webhook_secret_hash IS NOT NULL
    AND cc.webhook_secret_hash = p_secret_hash;
$$;
