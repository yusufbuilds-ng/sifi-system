BEGIN;

CREATE TABLE IF NOT EXISTS public.agent_enrollment_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  created_by_user_id uuid REFERENCES public.tenant_users(id) ON DELETE SET NULL,
  token_hash text NOT NULL UNIQUE,
  label text,
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  used_by_host_id uuid,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_agent_enrollment_tokens_tenant_created
  ON public.agent_enrollment_tokens (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_enrollment_tokens_tenant_expires
  ON public.agent_enrollment_tokens (tenant_id, expires_at DESC);

ALTER TABLE public.agent_enrollment_tokens ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_agent_enrollment_tokens ON public.agent_enrollment_tokens;
CREATE POLICY tenant_isolation_agent_enrollment_tokens ON public.agent_enrollment_tokens
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

CREATE TABLE IF NOT EXISTS public.tenant_hosts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  host_uid text NOT NULL,
  hostname text,
  os_name text,
  os_version text,
  agent_version text,
  host_secret_hash text NOT NULL UNIQUE,
  probe_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  last_heartbeat_at timestamptz,
  last_probe_at timestamptz,
  enrolled_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_tenant_hosts_tenant_host_uid UNIQUE (tenant_id, host_uid)
);

ALTER TABLE public.agent_enrollment_tokens DROP CONSTRAINT IF EXISTS agent_enrollment_tokens_tenant_id_fkey;
ALTER TABLE public.tenant_hosts DROP CONSTRAINT IF EXISTS tenant_hosts_tenant_id_fkey;

CREATE INDEX IF NOT EXISTS idx_tenant_hosts_tenant_created
  ON public.tenant_hosts (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tenant_hosts_tenant_heartbeat
  ON public.tenant_hosts (tenant_id, last_heartbeat_at DESC);

ALTER TABLE public.tenant_hosts ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_tenant_hosts ON public.tenant_hosts;
CREATE POLICY tenant_isolation_tenant_hosts ON public.tenant_hosts
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Atomic one-time enrollment token consumption. Returns tenant_id only when token is valid/unused/unexpired.
CREATE OR REPLACE FUNCTION public.consume_agent_enrollment_token(p_token_hash text)
RETURNS TABLE (token_id uuid, tenant_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  UPDATE public.agent_enrollment_tokens t
  SET used_at = now()
  WHERE t.token_hash = p_token_hash
    AND t.used_at IS NULL
    AND t.expires_at > now()
  RETURNING t.id, t.tenant_id;
END;
$$;

-- Resolve host by secret hash for heartbeat/probe auth. Returns only active (non-revoked) host.
CREATE OR REPLACE FUNCTION public.resolve_tenant_host_by_secret(p_secret_hash text)
RETURNS TABLE (host_id uuid, tenant_id uuid, host_uid text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  SELECT h.id, h.tenant_id, h.host_uid
  FROM public.tenant_hosts h
  WHERE h.host_secret_hash = p_secret_hash
    AND h.revoked_at IS NULL
  LIMIT 1;
END;
$$;

REVOKE ALL ON FUNCTION public.consume_agent_enrollment_token(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.resolve_tenant_host_by_secret(text) FROM PUBLIC;

DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT rolname FROM pg_roles
            WHERE rolcanlogin AND (rolname ~ '^sifi_ing' OR rolname = 'sifi_node')
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.consume_agent_enrollment_token(text) TO %I', r.rolname);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.resolve_tenant_host_by_secret(text) TO %I', r.rolname);
  END LOOP;

  FOR r IN SELECT rolname FROM pg_roles
            WHERE rolcanlogin AND (rolname ~ '^sifi_ing' OR rolname = 'sifi_node')
  LOOP
    EXECUTE format('GRANT SELECT ON public.agent_enrollment_tokens TO %I', r.rolname);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.tenant_hosts TO %I', r.rolname);
  END LOOP;
END $$;

COMMIT;
