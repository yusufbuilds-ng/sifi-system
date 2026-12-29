BEGIN;
ALTER TABLE public.tenant_users ADD COLUMN active boolean NOT NULL DEFAULT true,
  ADD CONSTRAINT membership_key UNIQUE (tenant_id,id);
ALTER TABLE public.tenant_auth_tokens ADD COLUMN user_id uuid,
  ADD FOREIGN KEY (tenant_id,user_id) REFERENCES public.tenant_users(tenant_id,id);
UPDATE public.tenant_auth_tokens SET revoked_at=now() WHERE user_id IS NULL AND revoked_at IS NULL;
CREATE FUNCTION public.beta_login(text) RETURNS TABLE(tenant_id uuid,id uuid,password_hash text)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT u.tenant_id,u.id,u.password_hash FROM public.tenant_users u
 WHERE u.active AND lower(u.email)=$1 AND u.auth_provider='password'
$$;
REVOKE ALL ON FUNCTION public.beta_login(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.beta_login(text) TO sifi_node;
COMMIT;
