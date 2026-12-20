CREATE OR REPLACE FUNCTION public.resolve_telegram_connection(p_connection_id uuid)
RETURNS TABLE (tenant_id uuid, is_active boolean)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT cc.tenant_id, cc.is_active
  FROM public.channel_connections cc
  WHERE cc.id = p_connection_id
    AND cc.channel_type = 'telegram'
    AND cc.revoked_at IS NULL;
$$;
