BEGIN;
CREATE FUNCTION public.beta_login_role(uuid,uuid) RETURNS text
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT role FROM public.tenant_users WHERE tenant_id=$1 AND id=$2 AND active
$$;
REVOKE ALL ON FUNCTION public.beta_login_role(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.beta_login_role(uuid,uuid) TO sifi_node;
ALTER TABLE public.security_events DROP CONSTRAINT security_events_event_check;
ALTER TABLE public.security_events ADD CHECK(event IN
 ('auth','chat','action','telegram','access','tool','quota','source_denied'));

-- No host secrets, free-form evidence or IP lists are copied into alerts.
CREATE TABLE public.host_watch (
 tenant_id uuid NOT NULL, host_id uuid NOT NULL REFERENCES public.tenant_hosts(id) ON DELETE CASCADE,
 codes text[] NOT NULL, checked_at timestamptz NOT NULL, changed_at timestamptz NOT NULL,
 PRIMARY KEY (tenant_id,host_id)
);
ALTER TABLE public.host_watch ENABLE ROW LEVEL SECURITY;
CREATE POLICY watch_tenant ON public.host_watch USING (tenant_id=public.current_tenant_id());
REVOKE ALL ON public.host_watch FROM PUBLIC,sifi_node,sifi_python;
GRANT SELECT ON public.host_watch TO sifi_node;

-- The scheduler can trigger evaluation, never supply tenant ids or read global rows.
CREATE FUNCTION public.evaluate_host_watch() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE changed integer;
BEGIN
 IF NOT pg_try_advisory_xact_lock(18321,28) THEN RETURN 0; END IF;
 WITH signals AS (
   SELECT h.tenant_id,h.id, array_remove(ARRAY[
     CASE WHEN coalesce(h.last_heartbeat_at,h.enrolled_at)<now()-interval '5 minutes' THEN 'unreachable'
          WHEN h.last_heartbeat_at IS NULL OR h.last_heartbeat_at<now()-interval '2 minutes' THEN 'late' END,
     CASE WHEN h.last_probe_at IS NULL OR h.last_probe_at<now()-interval '10 minutes' THEN 'probe_stale' END,
     CASE WHEN h.probe_json @? '$.resources.memory_percent ? (@ >= 90)' THEN 'memory' END,
     CASE WHEN h.probe_json @? '$.resources.disk_percent ? (@ >= 90)' THEN 'disk' END,
     CASE WHEN h.probe_json @? '$.resources.load_per_cpu ? (@ >= 2)' THEN 'load' END,
     CASE h.probe_json#>>'{resources,required_tcp}' WHEN 'missing' THEN 'listener_missing'
          WHEN 'unknown' THEN 'listener_unknown' END,
     CASE WHEN h.probe_json#>>'{systemd,available}'='false' THEN 'services_unknown' END,
     CASE WHEN h.probe_json @? '$.systemd.failed_units[0]' THEN 'service_failed' END,
     CASE WHEN h.probe_json @? '$.security.findings[*] ? (@.severity == "high" || @.severity == "critical")'
          AND EXISTS (SELECT FROM jsonb_array_elements(CASE WHEN jsonb_typeof(h.probe_json#>'{security,findings}')='array'
               THEN h.probe_json#>'{security,findings}' ELSE '[]' END) f
             WHERE f->>'severity' IN ('high','critical') AND coalesce(f->>'remediation_status','open')
               NOT IN ('fixed','closed','resolved','suppressed','remediated','auto_remediated')) THEN 'posture' END,
     CASE WHEN h.probe_json#>>'{security,firewall}' IN ('inactive','disabled','off') THEN 'firewall' END
   ],NULL) AS codes
   FROM public.tenant_hosts h LEFT JOIN public.host_watch w ON (w.tenant_id,w.host_id)=(h.tenant_id,h.id)
   WHERE h.revoked_at IS NULL AND (w.checked_at IS NULL OR w.checked_at < now()-interval '20 seconds')
 ), updates AS (
   INSERT INTO public.host_watch AS w(tenant_id,host_id,codes,checked_at,changed_at)
   SELECT tenant_id,id,codes,now(),now() FROM signals
   ON CONFLICT(tenant_id,host_id) DO UPDATE SET codes=excluded.codes, checked_at=now(),
    changed_at=CASE WHEN w.codes<>excluded.codes THEN now() ELSE w.changed_at END
   RETURNING tenant_id,host_id,codes,changed_at
 )
 INSERT INTO public.audit_logs(tenant_id,actor_type,actor_id,action,resource_type,resource_id,payload)
 SELECT tenant_id,'system','host-watch',CASE WHEN cardinality(codes)=0 THEN 'monitor.clear' ELSE 'monitor.alert' END,
   'host',host_id::text,jsonb_build_object('signals',codes) FROM updates WHERE changed_at=now();
 GET DIAGNOSTICS changed = ROW_COUNT;
 RETURN changed;
END $$;
REVOKE ALL ON FUNCTION public.evaluate_host_watch() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.evaluate_host_watch() TO sifi_node;
COMMIT;
