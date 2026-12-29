BEGIN;
CREATE TABLE public.user_sessions (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL, user_id uuid NOT NULL,
 expires_at timestamptz NOT NULL DEFAULT now()+interval '1 day', revoked_at timestamptz,
 FOREIGN KEY(tenant_id,user_id) REFERENCES public.tenant_users(tenant_id,id)
);
GRANT INSERT(id,tenant_id,user_id), SELECT(id,tenant_id,user_id), UPDATE(revoked_at) ON public.user_sessions TO sifi_node;
CREATE FUNCTION public.resolve_beta_session(uuid,uuid,uuid)
RETURNS TABLE(tenant_id uuid,user_id uuid,email text,role text)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT u.tenant_id,u.id,u.email,u.role FROM public.tenant_users u JOIN public.user_sessions s
 ON (s.tenant_id,s.user_id)=(u.tenant_id,u.id)
 WHERE u.active AND s.tenant_id=$1 AND s.user_id=$2 AND s.id=$3 AND s.expires_at>now() AND s.revoked_at IS NULL
$$;
CREATE FUNCTION public.resolve_beta_token(text)
RETURNS TABLE(tenant_id uuid,user_id uuid,email text,role text,token_id uuid,scopes text[])
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT u.tenant_id,u.id,u.email,u.role,t.id,t.scopes FROM public.tenant_users u JOIN public.tenant_auth_tokens t
 ON (t.tenant_id,t.user_id)=(u.tenant_id,u.id)
 WHERE u.active AND t.token_hash=$1 AND t.expires_at>now() AND t.revoked_at IS NULL
$$;
REVOKE ALL ON FUNCTION public.resolve_beta_session(uuid,uuid,uuid),public.resolve_beta_token(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_beta_session(uuid,uuid,uuid),public.resolve_beta_token(text) TO sifi_node;
COMMIT;
