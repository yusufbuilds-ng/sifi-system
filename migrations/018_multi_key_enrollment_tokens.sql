BEGIN;

ALTER TABLE public.agent_enrollment_tokens
  ADD COLUMN IF NOT EXISTS token_prefix text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS name text,
  ADD COLUMN IF NOT EXISTS last_used_at timestamptz,
  ADD COLUMN IF NOT EXISTS revoked_at timestamptz,
  ADD COLUMN IF NOT EXISTS enrollment_count integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS reusable boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS idx_agent_enrollment_tokens_creator
  ON public.agent_enrollment_tokens (tenant_id, created_by_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_enrollment_tokens_active
  ON public.agent_enrollment_tokens (tenant_id, created_at DESC)
  WHERE revoked_at IS NULL;

CREATE OR REPLACE FUNCTION public.resolve_agent_enrollment_token(p_token_hash text)
RETURNS TABLE (token_id uuid, tenant_id uuid, created_by_user_id uuid, reusable boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  SELECT t.id, t.tenant_id, t.created_by_user_id, t.reusable
  FROM public.agent_enrollment_tokens t
  WHERE t.token_hash = p_token_hash
    AND t.revoked_at IS NULL
    AND (t.expires_at IS NULL OR t.expires_at > now())
    AND t.reusable = true
  LIMIT 1;
END;
$$;

CREATE OR REPLACE FUNCTION public.resolve_tenant_user_id(p_tenant_id uuid, p_email text)
RETURNS TABLE (user_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  SELECT u.id
  FROM public.tenant_users u
  WHERE u.tenant_id = p_tenant_id
    AND lower(u.email) = lower(COALESCE(p_email, ''))
  LIMIT 1;
END;
$$;

REVOKE ALL ON FUNCTION public.resolve_agent_enrollment_token(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.resolve_tenant_user_id(uuid, text) FROM PUBLIC;

DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT rolname FROM pg_roles
            WHERE rolcanlogin AND (rolname ~ '^sifi_ing' OR rolname = 'sifi_node')
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.resolve_agent_enrollment_token(text) TO %I', r.rolname);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.resolve_tenant_user_id(uuid, text) TO %I', r.rolname);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON public.agent_enrollment_tokens TO %I', r.rolname);
    EXECUTE format('GRANT SELECT ON public.tenant_users TO %I', r.rolname);
    EXECUTE format('GRANT INSERT ON public.audit_logs TO %I', r.rolname);
  END LOOP;
END $$;

COMMIT;
