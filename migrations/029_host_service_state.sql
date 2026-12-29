BEGIN;

-- Normalized service state keeps the current probe useful to the chat path and
-- lets the overview query service liveness without exposing host credentials.
CREATE TABLE IF NOT EXISTS public.host_service_state (
  tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
  host_id uuid NOT NULL REFERENCES public.tenant_hosts(id) ON DELETE CASCADE,
  unit text NOT NULL CHECK (unit <> '' AND length(unit) <= 128),
  state text NOT NULL CHECK (state IN ('active','running','inactive','failed','exited','unknown')),
  observed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, host_id, unit)
);

ALTER TABLE public.host_service_state ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS host_service_state_tenant ON public.host_service_state;
CREATE POLICY host_service_state_tenant ON public.host_service_state
  USING (tenant_id = public.current_tenant_id())
  WITH CHECK (tenant_id = public.current_tenant_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON public.host_service_state TO sifi_node;
REVOKE ALL ON public.host_service_state FROM PUBLIC, sifi_python;

COMMIT;
