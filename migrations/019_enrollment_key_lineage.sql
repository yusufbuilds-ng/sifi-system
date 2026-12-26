BEGIN;

ALTER TABLE public.agent_enrollment_tokens
  ALTER COLUMN expires_at DROP NOT NULL,
  ADD COLUMN IF NOT EXISTS created_by text;

UPDATE public.agent_enrollment_tokens t
SET created_by = u.email
FROM public.tenant_users u
WHERE t.created_by_user_id = u.id
  AND (t.created_by IS NULL OR t.created_by = '');

ALTER TABLE public.tenant_hosts
  ADD COLUMN IF NOT EXISTS enrollment_key_id uuid,
  ADD COLUMN IF NOT EXISTS revocation_reason text;

CREATE INDEX IF NOT EXISTS idx_tenant_hosts_enrollment_key
  ON public.tenant_hosts (tenant_id, enrollment_key_id)
  WHERE enrollment_key_id IS NOT NULL;

UPDATE public.tenant_hosts h
SET enrollment_key_id = t.id
FROM public.agent_enrollment_tokens t
WHERE h.enrollment_key_id IS NULL
  AND t.used_by_host_id = h.id
  AND t.tenant_id = h.tenant_id;

CREATE OR REPLACE FUNCTION public.inspect_agent_enrollment_token(p_token_hash text)
RETURNS TABLE (token_id uuid, tenant_id uuid, revoked_at timestamptz, expires_at timestamptz, reusable boolean)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  SELECT t.id, t.tenant_id, t.revoked_at, t.expires_at, t.reusable
  FROM public.agent_enrollment_tokens t
  WHERE t.token_hash = p_token_hash
  LIMIT 1;
END;
$$;

CREATE OR REPLACE FUNCTION public.revoke_hosts_for_enrollment_key(p_token_id uuid, p_reason text)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_count integer;
BEGIN
  IF p_token_id IS NULL THEN
    RETURN 0;
  END IF;
  UPDATE public.tenant_hosts h
  SET revoked_at = COALESCE(h.revoked_at, now()),
      revocation_reason = COALESCE(h.revocation_reason, p_reason),
      updated_at = now()
  WHERE h.enrollment_key_id = p_token_id
    AND h.revoked_at IS NULL;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;

CREATE OR REPLACE FUNCTION public.expire_hosts_for_enrollment_keys()
RETURNS TABLE (host_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  UPDATE public.tenant_hosts h
  SET revoked_at = now(),
      revocation_reason = 'enrollment_key_expired',
      updated_at = now()
  FROM public.agent_enrollment_tokens t
  WHERE h.enrollment_key_id = t.id
    AND h.revoked_at IS NULL
    AND t.expires_at IS NOT NULL
    AND t.expires_at <= now()
  RETURNING h.id;
END;
$$;

CREATE OR REPLACE FUNCTION public.resolve_tenant_host_lease(p_secret_hash text)
RETURNS TABLE (
  host_id uuid,
  tenant_id uuid,
  host_uid text,
  active boolean,
  revoked_at timestamptz,
  revocation_reason text,
  key_revoked boolean,
  key_expired boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  SELECT
    h.id,
    h.tenant_id,
    h.host_uid,
    (h.revoked_at IS NULL
      AND (h.enrollment_key_id IS NULL OR (
        t.id IS NOT NULL
        AND t.revoked_at IS NULL
        AND (t.expires_at IS NULL OR t.expires_at > now())
      ))) AS active,
    h.revoked_at,
    h.revocation_reason,
    (t.revoked_at IS NOT NULL) AS key_revoked,
    (t.expires_at IS NOT NULL AND t.expires_at <= now()) AS key_expired
  FROM public.tenant_hosts h
  LEFT JOIN public.agent_enrollment_tokens t ON t.id = h.enrollment_key_id
  WHERE h.host_secret_hash = p_secret_hash
  LIMIT 1;
END;
$$;

CREATE OR REPLACE FUNCTION public.resolve_tenant_host_by_secret(p_secret_hash text)
RETURNS TABLE (host_id uuid, tenant_id uuid, host_uid text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN QUERY
  SELECT l.host_id, l.tenant_id, l.host_uid
  FROM public.resolve_tenant_host_lease(p_secret_hash) l
  WHERE l.active = true
  LIMIT 1;
END;
$$;

REVOKE ALL ON FUNCTION public.inspect_agent_enrollment_token(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.revoke_hosts_for_enrollment_key(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.expire_hosts_for_enrollment_keys() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.resolve_tenant_host_lease(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.resolve_tenant_host_by_secret(text) FROM PUBLIC;

DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT rolname FROM pg_roles
            WHERE rolcanlogin AND (rolname ~ '^sifi_ing' OR rolname = 'sifi_node')
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.inspect_agent_enrollment_token(text) TO %I', r.rolname);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.revoke_hosts_for_enrollment_key(uuid, text) TO %I', r.rolname);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.expire_hosts_for_enrollment_keys() TO %I', r.rolname);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.resolve_tenant_host_lease(text) TO %I', r.rolname);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.resolve_tenant_host_by_secret(text) TO %I', r.rolname);
  END LOOP;
END $$;

DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT rolname FROM pg_roles
            WHERE rolcanlogin AND (rolname ~ '^sifi_core' OR rolname = 'sifi_python')
  LOOP
    EXECUTE format('GRANT SELECT ON public.tenant_hosts, public.agent_enrollment_tokens TO %I', r.rolname);
  END LOOP;
END $$;

COMMIT;
