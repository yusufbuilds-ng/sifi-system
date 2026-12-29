BEGIN;
CREATE TABLE public.telegram_memberships (
 connection_id uuid NOT NULL REFERENCES public.channel_connections(id),
 tenant_id uuid NOT NULL, user_id uuid NOT NULL, telegram_id bigint NOT NULL CHECK(telegram_id>0),
 revoked_at timestamptz, PRIMARY KEY(connection_id,telegram_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES public.tenant_users(tenant_id,id)
);
CREATE FUNCTION public.telegram_actor(uuid,bigint) RETURNS TABLE(tenant_id uuid,user_id uuid,role text)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT u.tenant_id,u.id,u.role FROM public.telegram_memberships m
 JOIN public.channel_connections c ON c.id=m.connection_id AND c.tenant_id=m.tenant_id
 JOIN public.tenant_users u ON u.id=m.user_id AND u.tenant_id=m.tenant_id
 WHERE c.id=$1 AND c.channel_type='telegram' AND c.is_active AND c.revoked_at IS NULL
 AND m.telegram_id=$2 AND m.revoked_at IS NULL AND u.active
 AND u.role IN ('owner','admin','member')
$$;
REVOKE ALL ON FUNCTION public.telegram_actor(uuid,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.telegram_actor(uuid,bigint) TO sifi_node,sifi_python;
COMMIT;
