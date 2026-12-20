BEGIN;

ALTER TABLE tenants
  ADD COLUMN IF NOT EXISTS model_name TEXT NOT NULL DEFAULT 'qwen:latest',
  ADD COLUMN IF NOT EXISTS max_context_turns INT NOT NULL DEFAULT 16 CHECK (max_context_turns BETWEEN 1 AND 100),
  ADD COLUMN IF NOT EXISTS max_output_tokens INT NOT NULL DEFAULT 512 CHECK (max_output_tokens BETWEEN 64 AND 4096),
  ADD COLUMN IF NOT EXISTS rate_limit_per_min INT NOT NULL DEFAULT 30 CHECK (rate_limit_per_min BETWEEN 1 AND 1000);

CREATE TABLE IF NOT EXISTS channel_link_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  channel_type TEXT NOT NULL CHECK (channel_type IN ('telegram', 'slack', 'discord', 'whatsapp')),
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS webhook_dedup (
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  channel_type TEXT NOT NULL,
  channel_connection_id UUID NOT NULL REFERENCES channel_connections(id) ON DELETE CASCADE,
  external_event_id TEXT NOT NULL,
  seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (channel_type, channel_connection_id, external_event_id)
);

ALTER TABLE channel_connections
  ADD COLUMN IF NOT EXISTS webhook_secret_hash TEXT,
  ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS uq_channel_connections_tenant_id
  ON channel_connections (tenant_id, id);

CREATE INDEX IF NOT EXISTS idx_chat_history_tenant_conn_user_created
  ON chat_history (tenant_id, channel_connection_id, external_user_id, created_at DESC);

ALTER TABLE channel_link_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_dedup ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_link_tokens ON channel_link_tokens;
CREATE POLICY tenant_isolation_link_tokens ON channel_link_tokens
  USING (tenant_id = current_tenant_id());

DROP POLICY IF EXISTS tenant_isolation_webhook_dedup ON webhook_dedup;
CREATE POLICY tenant_isolation_webhook_dedup ON webhook_dedup
  USING (tenant_id = current_tenant_id());

GRANT SELECT, INSERT, UPDATE, DELETE ON channel_link_tokens, webhook_dedup TO sifi_node;
GRANT SELECT, INSERT ON webhook_dedup TO sifi_python;

COMMIT;
