BEGIN;

CREATE TABLE IF NOT EXISTS public.tenant_auth_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  token_prefix text NOT NULL,
  token_hash text NOT NULL UNIQUE,
  created_by text,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);

CREATE INDEX IF NOT EXISTS idx_tenant_auth_tokens_tenant_created
  ON public.tenant_auth_tokens (tenant_id, created_at DESC);

-- At most one active (non-revoked) auth token per tenant.
CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_auth_tokens_one_active
  ON public.tenant_auth_tokens (tenant_id)
  WHERE revoked_at IS NULL;

ALTER TABLE public.tenant_auth_tokens ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_tenant_auth_tokens ON public.tenant_auth_tokens;
CREATE POLICY tenant_isolation_tenant_auth_tokens ON public.tenant_auth_tokens
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Resolve active tenant auth token by hash for unauthenticated enrollment.
-- Returns tenant_id only when token is active (not revoked). Does NOT consume/revoke the token.
CREATE OR REPLACE FUNCTION public.resolve_tenant_auth_token(p_token_hash text)
RETURNS TABLE (token_id uuid, tenant_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  SELECT t.id, t.tenant_id
  FROM public.tenant_auth_tokens t
  WHERE t.token_hash = p_token_hash
    AND t.revoked_at IS NULL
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
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON public.tenant_auth_tokens TO %I', r.rolname);
  END LOOP;
END $$;

COMMIT;
