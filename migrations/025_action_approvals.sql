BEGIN;
-- Only a separate, trusted approval service/operator may insert records.
CREATE TABLE public.action_approvals (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, requester uuid NOT NULL,
 approver uuid NOT NULL CHECK(approver<>requester), action text NOT NULL,
 args jsonb NOT NULL, expires_at timestamptz NOT NULL, consumed_at timestamptz,
 FOREIGN KEY(tenant_id,requester) REFERENCES public.tenant_users(tenant_id,id),
 FOREIGN KEY(tenant_id,approver) REFERENCES public.tenant_users(tenant_id,id)
);
REVOKE ALL ON public.action_approvals FROM PUBLIC,sifi_node,sifi_python;
CREATE FUNCTION public.consume_beta_approval(uuid,uuid,uuid,text,jsonb) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH used AS (
 UPDATE public.action_approvals a SET consumed_at=now()
 WHERE a.id=$1 AND a.tenant_id=$2 AND a.requester=$3 AND a.action=$4 AND a.args=$5
 AND a.action IN ('host.status','host.services','host.probe','recall_memory','select_playbook')
 AND a.expires_at>now() AND a.consumed_at IS NULL
 AND 2=(SELECT count(*) FROM public.tenant_users u WHERE u.tenant_id=a.tenant_id
 AND u.active AND u.role IN ('owner','admin') AND u.id IN (a.requester,a.approver))
 RETURNING id) SELECT EXISTS(SELECT FROM used)
$$;
REVOKE ALL ON FUNCTION public.consume_beta_approval(uuid,uuid,uuid,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.consume_beta_approval(uuid,uuid,uuid,text,jsonb) TO sifi_node,sifi_python;
COMMIT;
