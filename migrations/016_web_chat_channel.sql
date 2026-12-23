BEGIN;

ALTER TABLE public.channel_connections
  DROP CONSTRAINT IF EXISTS channel_connections_channel_type_check;

ALTER TABLE public.channel_connections
  ADD CONSTRAINT channel_connections_channel_type_check
  CHECK (channel_type IN ('telegram', 'slack', 'discord', 'whatsapp', 'web'));

COMMIT;
