BEGIN;

ALTER TABLE public.tenant_users ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_tenant_users ON public.tenant_users;
CREATE POLICY tenant_isolation_tenant_users ON public.tenant_users
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE public.tenant_sso_providers ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_sso_providers ON public.tenant_sso_providers;
CREATE POLICY tenant_isolation_sso_providers ON public.tenant_sso_providers
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

CREATE TABLE IF NOT EXISTS public.channel_connect_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  created_by_user_id uuid NOT NULL,
  channel_type text NOT NULL CHECK (channel_type IN ('telegram', 'slack', 'discord', 'whatsapp')),
  session_token_hash text NOT NULL UNIQUE,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'awaiting_selection', 'completed', 'expired', 'revoked')),
  discovered_chats jsonb NOT NULL DEFAULT '[]'::jsonb,
  selected_external_chat_id text,
  selected_external_user_id text,
  expires_at timestamptz NOT NULL DEFAULT (now() + interval '15 minutes'),
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_connect_sessions_tenant_status
  ON public.channel_connect_sessions (tenant_id, status, expires_at);
ALTER TABLE public.channel_connect_sessions ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_connect_sessions ON public.channel_connect_sessions;
CREATE POLICY tenant_isolation_connect_sessions ON public.channel_connect_sessions
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS channel_bindings_tenant_isolation ON public.channel_bindings;
CREATE POLICY channel_bindings_tenant_isolation ON public.channel_bindings
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS tenant_subscriptions_tenant_isolation ON public.tenant_subscriptions;
CREATE POLICY tenant_subscriptions_tenant_isolation ON public.tenant_subscriptions
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

CREATE OR REPLACE FUNCTION public.record_connect_session_chat(
  p_channel_type text,
  p_external_chat_id text,
  p_title text,
  p_chat_type text,
  p_actor_id text,
  p_session_token_hash text DEFAULT NULL
)
RETURNS TABLE (session_id uuid, tenant_id uuid, discovered_count int)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_session public.channel_connect_sessions%ROWTYPE;
  v_entry jsonb;
  v_chats jsonb;
BEGIN
  IF p_session_token_hash IS NOT NULL AND length(p_session_token_hash) > 0 THEN
    SELECT * INTO v_session
    FROM public.channel_connect_sessions
    WHERE session_token_hash = p_session_token_hash
      AND channel_type = p_channel_type
      AND status IN ('pending', 'awaiting_selection')
      AND expires_at > now()
    ORDER BY created_at DESC
    LIMIT 1
    FOR UPDATE;
  ELSE
    SELECT * INTO v_session
    FROM public.channel_connect_sessions
    WHERE channel_type = p_channel_type
      AND status IN ('pending', 'awaiting_selection')
      AND expires_at > now()
    ORDER BY created_at DESC
    LIMIT 1
    FOR UPDATE;
  END IF;

  IF NOT FOUND THEN
    RETURN;
  END IF;

  v_entry := jsonb_build_object(
    'chat_id', p_external_chat_id,
    'title', COALESCE(NULLIF(p_title, ''), p_external_chat_id),
    'chat_type', COALESCE(NULLIF(p_chat_type, ''), 'group'),
    'actor_id', p_actor_id,
    'verified_admin', true,
    'discovered_at', now()
  );

  SELECT COALESCE(jsonb_agg(elem), '[]'::jsonb)
  INTO v_chats
  FROM jsonb_array_elements(v_session.discovered_chats) AS elem
  WHERE elem->>'chat_id' IS DISTINCT FROM p_external_chat_id;

  v_chats := v_chats || jsonb_build_array(v_entry);

  UPDATE public.channel_connect_sessions
  SET discovered_chats = v_chats,
      status = 'awaiting_selection'
  WHERE id = v_session.id
  RETURNING * INTO v_session;

  session_id := v_session.id;
  tenant_id := v_session.tenant_id;
  discovered_count := jsonb_array_length(v_session.discovered_chats);
  RETURN NEXT;
END;
$$;

DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT rolname FROM pg_roles
           WHERE rolcanlogin AND (rolname ~ '^sifi_ing' OR rolname = 'sifi_node')
  LOOP
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON public.channel_bindings TO %I', r.rolname);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON public.channel_connect_sessions TO %I', r.rolname);
    EXECUTE format('GRANT SELECT ON public.tenant_sso_providers TO %I', r.rolname);
    EXECUTE format('GRANT EXECUTE ON FUNCTION public.record_connect_session_chat(text, text, text, text, text, text) TO %I', r.rolname);
  END LOOP;

  FOR r IN SELECT rolname FROM pg_roles
           WHERE rolcanlogin AND (rolname ~ '^sifi_cor' OR rolname = 'sifi_python')
  LOOP
    EXECUTE format('REVOKE INSERT ON public.webhook_dedup FROM %I', r.rolname);
  END LOOP;

  FOR r IN SELECT rolname FROM pg_roles WHERE rolcanlogin
  LOOP
    EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON public.audit_logs FROM %I', r.rolname);
  END LOOP;
  REVOKE UPDATE, DELETE, TRUNCATE ON public.audit_logs FROM PUBLIC;
END $$;

COMMIT;
