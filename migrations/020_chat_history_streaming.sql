DROP POLICY IF EXISTS tenant_isolation_chat ON public.chat_history;
CREATE POLICY tenant_isolation_chat ON public.chat_history
  USING (tenant_id = current_tenant_id())
  WITH CHECK (tenant_id = current_tenant_id());

GRANT INSERT (tenant_id, channel_connection_id, external_user_id, role, content, metadata)
  ON public.chat_history TO sifi_node;
