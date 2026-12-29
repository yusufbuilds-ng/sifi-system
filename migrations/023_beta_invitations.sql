BEGIN;
CREATE TABLE public.beta_invitations (
 token_hash text PRIMARY KEY CHECK(length(token_hash)=64),
 email text NOT NULL CHECK(email=lower(email)), tenant_id uuid NOT NULL REFERENCES public.tenants(id),
 expires_at timestamptz NOT NULL, consumed_at timestamptz
);
CREATE FUNCTION public.accept_beta_invite(text,text,text) RETURNS TABLE(tenant_id uuid,id uuid,email text,role text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE target uuid;
BEGIN
 UPDATE public.beta_invitations i SET consumed_at=now()
 WHERE i.token_hash=$1 AND i.email=$2 AND i.consumed_at IS NULL AND i.expires_at>now()
 RETURNING i.tenant_id INTO target;
 IF target IS NULL THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(207701);
 IF (SELECT count(*) FROM public.tenant_users u WHERE u.role='member' AND u.active)>=20
 THEN RAISE EXCEPTION 'beta full'; END IF;
 RETURN QUERY INSERT INTO public.tenant_users AS u(tenant_id,email,password_hash,role)
 VALUES(target,$2,$3,'member') RETURNING u.tenant_id,u.id,u.email,u.role;
END $$;
REVOKE ALL ON FUNCTION public.accept_beta_invite(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.accept_beta_invite(text,text,text) TO sifi_node;
COMMIT;
