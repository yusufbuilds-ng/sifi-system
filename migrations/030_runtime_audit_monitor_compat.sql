BEGIN;

-- 027 created the table and grants. 028 added source_denied to the event
-- constraint. This idempotent repair keeps an EC2 database safe when those
-- migrations were applied separately or the service role was recreated.
DO $$
BEGIN
  IF to_regclass('public.security_events') IS NOT NULL THEN
    ALTER TABLE public.security_events DROP CONSTRAINT IF EXISTS security_events_event_check;
    ALTER TABLE public.security_events ADD CONSTRAINT security_events_event_check CHECK (
      event IN ('auth','chat','action','telegram','access','tool','quota','source_denied')
    );
    GRANT USAGE ON SCHEMA public TO sifi_node, sifi_python;
    GRANT INSERT (tenant_id,user_id,event,outcome) ON public.security_events TO sifi_node, sifi_python;
  END IF;
END $$;

DO $$
BEGIN
  IF to_regprocedure('public.evaluate_host_watch()') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION public.evaluate_host_watch() TO sifi_node;
  END IF;
END $$;

COMMIT;
