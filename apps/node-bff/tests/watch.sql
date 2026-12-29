-- Run with ON_ERROR_STOP against an isolated, migrated test database as its owner.
BEGIN;
INSERT INTO tenants(name) VALUES ('watch-a') RETURNING id AS tenant_a \gset
INSERT INTO tenants(name) VALUES ('watch-b') RETURNING id AS tenant_b \gset
INSERT INTO tenant_hosts(tenant_id,host_uid,hostname,host_secret_hash,last_heartbeat_at,last_probe_at,probe_json)
VALUES (:'tenant_a','sample-a','web',gen_random_uuid()::text,now(),now(),
 '{"resources":{"memory_percent":98,"required_tcp":"missing"},"systemd":{"failed_units":["test"]},"security":{"findings":[{"severity":"high"}]}}'),
 (:'tenant_b','sample-b','db',gen_random_uuid()::text,now()-interval '6 minutes',null,'{}');
INSERT INTO chat_history(tenant_id,external_user_id,role,content) VALUES
 (:'tenant_a','web:one','user','a'),(:'tenant_a','web:two','user','b'),(:'tenant_b','web:one','user','c');
INSERT INTO tenant_users(tenant_id,email,password_hash) VALUES
 (:'tenant_a','watch-one@example.invalid','disabled'),(:'tenant_a','watch-two@example.invalid','disabled');
INSERT INTO action_approvals(tenant_id,requester,approver,action,args,expires_at)
 SELECT a.tenant_id,a.id,b.id,'host.status','{}',now()+interval '1 minute'
 FROM tenant_users a JOIN tenant_users b ON a.tenant_id=b.tenant_id AND a.id<b.id
 WHERE a.tenant_id=:'tenant_a';
SELECT set_config('test.approval',id::text,true),set_config('test.actor',requester::text,true)
 FROM action_approvals WHERE tenant_id=:'tenant_a';
SET LOCAL ROLE sifi_node;
SET LOCAL app.web_identity = 'web:one';
SET LOCAL app.tenant_id = :'tenant_a';
SELECT evaluate_host_watch();
DO $$ BEGIN
 IF (SELECT count(*) FROM host_watch) <> 1 OR
    NOT EXISTS (SELECT FROM host_watch WHERE codes=ARRAY['memory','listener_missing','service_failed','posture'])
    OR (SELECT count(*) FROM audit_logs WHERE action='monitor.alert') <> 1
    OR (SELECT count(*) FROM tenant_hosts) <> 1 THEN RAISE EXCEPTION 'tenant A isolation or signals'; END IF;
 IF evaluate_host_watch() <> 0 THEN RAISE EXCEPTION 'duplicate alert'; END IF;
END $$;
SET LOCAL app.tenant_id = :'tenant_b';
DO $$ BEGIN
 IF (SELECT count(*) FROM host_watch) <> 1 OR
    NOT EXISTS (SELECT FROM host_watch WHERE codes=ARRAY['unreachable','probe_stale'])
    THEN RAISE EXCEPTION 'tenant B isolation or downtime'; END IF;
END $$;
DO $$ BEGIN
 IF consume_beta_approval(current_setting('test.approval')::uuid,current_tenant_id(),
   current_setting('test.actor')::uuid,'host.status','{}') THEN RAISE EXCEPTION 'cross-tenant approval'; END IF;
END $$;
SET LOCAL app.tenant_id = :'tenant_a';
DO $$ BEGIN
 IF (SELECT count(*) FROM chat_history) <> 1 OR NOT EXISTS (SELECT FROM chat_history WHERE content='a')
 THEN RAISE EXCEPTION 'chat isolation'; END IF;
 IF NOT consume_beta_approval(current_setting('test.approval')::uuid,current_tenant_id(),
   current_setting('test.actor')::uuid,'host.status','{}') THEN RAISE EXCEPTION 'missing approval'; END IF;
END $$;
ROLLBACK;
