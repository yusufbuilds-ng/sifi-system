BEGIN;
CREATE TABLE public.security_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), created_at timestamptz NOT NULL DEFAULT now(),
 tenant_id uuid, user_id uuid, event text NOT NULL CHECK(event IN
 ('auth','chat','action','telegram','access','tool','quota')),
 outcome integer NOT NULL CHECK(outcome BETWEEN 100 AND 599)
);
CREATE INDEX security_actor ON public.security_events(tenant_id,user_id,created_at);
REVOKE ALL ON public.security_events FROM PUBLIC,sifi_node,sifi_python;
GRANT INSERT(tenant_id,user_id,event,outcome) ON public.security_events TO sifi_node,sifi_python;
COMMIT;
