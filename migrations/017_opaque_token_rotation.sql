BEGIN;

ALTER TABLE public.tenant_auth_tokens
  ADD COLUMN IF NOT EXISTS scopes text[] NOT NULL DEFAULT '{}'::text[];

ALTER TABLE public.tenant_auth_tokens
  ADD COLUMN IF NOT EXISTS expires_at timestamptz;

ALTER TABLE public.tenant_auth_tokens
  ADD COLUMN IF NOT EXISTS last_used_at timestamptz;

DROP INDEX IF EXISTS public.uq_tenant_auth_tokens_one_active;

CREATE INDEX IF NOT EXISTS idx_tenant_auth_tokens_active_tenant
  ON public.tenant_auth_tokens (tenant_id, created_at DESC)
  WHERE revoked_at IS NULL;

CREATE OR REPLACE FUNCTION public.resolve_tenant_auth_token(p_token_hash text)
RETURNS TABLE (token_id uuid, tenant_id uuid, scopes text[])
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  SELECT t.id, t.tenant_id, t.scopes
  FROM public.tenant_auth_tokens t
  WHERE t.token_hash = p_token_hash
    AND t.revoked_at IS NULL
    AND (t.expires_at IS NULL OR t.expires_at > now())
  LIMIT 1;
END;
$$;

REVOKE ALL ON FUNCTION public.resolve_tenant_auth_token(text) FROM PUBLIC;

DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT rolname FROM pg_roles
            WHERE rolcanlogin AND (rolname ~ '^sifi_ing' OR rolname = 'sifi_node')
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.resolve_tenant_auth_token(text) TO %I', r.rolname);
  END LOOP;
END $$;

COMMIT;
