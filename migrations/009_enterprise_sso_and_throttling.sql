CREATE TABLE IF NOT EXISTS public.tenant_sso_providers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  domain text NOT NULL,
  provider_type text NOT NULL CHECK (provider_type IN ('oidc', 'saml')),
  issuer_url text NOT NULL,
  client_id text NOT NULL,
  client_secret_enc text NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (domain)
);

CREATE TABLE IF NOT EXISTS public.auth_oidc_states (
  state_hash text PRIMARY KEY,
  domain text NOT NULL,
  nonce_hash text NOT NULL,
  code_verifier_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz
);

ALTER TABLE public.tenant_users
  ADD COLUMN IF NOT EXISTS auth_provider text NOT NULL DEFAULT 'password',
  ADD COLUMN IF NOT EXISTS subject_id text,
  ADD COLUMN IF NOT EXISTS last_login_at timestamptz;

CREATE INDEX IF NOT EXISTS idx_tenant_sso_domain ON public.tenant_sso_providers (lower(domain));
