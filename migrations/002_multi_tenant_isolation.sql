BEGIN;

CREATE TABLE IF NOT EXISTS tenants (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  model_name TEXT NOT NULL DEFAULT 'qwen:latest',
  max_context_turns INT NOT NULL DEFAULT 16 CHECK (max_context_turns BETWEEN 1 AND 100),
  max_output_tokens INT NOT NULL DEFAULT 512 CHECK (max_output_tokens BETWEEN 64 AND 4096),
  rate_limit_per_min INT NOT NULL DEFAULT 30 CHECK (rate_limit_per_min BETWEEN 1 AND 1000),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS channel_link_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  channel_type TEXT NOT NULL CHECK (channel_type IN ('telegram')),
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS webhook_dedup (
  channel_type TEXT NOT NULL,
  connection_id UUID NOT NULL,
  external_event_id TEXT NOT NULL,
  seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (channel_type, connection_id, external_event_id)
);

-- Ensure channel_connections supports tenant-scoped uniqueness and AAD binding
ALTER TABLE channel_connections
  ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  ADD COLUMN IF NOT EXISTS webhook_secret_hash TEXT,
  ADD COLUMN IF NOT EXISTS external_account_id TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS uq_channel_connections_tenant_id
  ON channel_connections (tenant_id, id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_channel_connections_channel_account
  ON channel_connections (channel_type, external_account_id)
  WHERE external_account_id IS NOT NULL AND status = 'active';

-- Enforce tenant_id on conversations/messages if those tables already exist
DO $$
BEGIN
  IF to_regclass('public.conversations') IS NOT NULL THEN
    ALTER TABLE conversations
      ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
    CREATE INDEX IF NOT EXISTS idx_conversations_tenant_key
      ON conversations (tenant_id, conversation_key);
  END IF;

  IF to_regclass('public.messages') IS NOT NULL THEN
    ALTER TABLE messages
      ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
    CREATE INDEX IF NOT EXISTS idx_messages_tenant_created
      ON messages (tenant_id, created_at DESC);
  END IF;
END $$;

COMMIT;
