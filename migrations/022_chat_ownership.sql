BEGIN;
-- Legacy web rows stay in place for recovery, inaccessible to application roles.
ALTER TABLE public.chat_history ADD COLUMN quarantined boolean NOT NULL DEFAULT false;
UPDATE public.chat_history SET quarantined=true WHERE external_user_id LIKE 'web:%';
CREATE POLICY exclude_quarantine ON public.chat_history AS RESTRICTIVE
 FOR ALL TO sifi_node,sifi_python USING (NOT quarantined) WITH CHECK (NOT quarantined);
-- Secondary defense if a web history query accidentally omits its owner filter.
CREATE POLICY web_history_owner ON public.chat_history AS RESTRICTIVE
 FOR ALL TO sifi_node,sifi_python USING (
   external_user_id NOT LIKE 'web:%' OR
   external_user_id = current_setting('app.web_identity',true)
 );
CREATE INDEX chat_owner_history ON public.chat_history(tenant_id,external_user_id,created_at)
 WHERE NOT quarantined;
COMMIT;
