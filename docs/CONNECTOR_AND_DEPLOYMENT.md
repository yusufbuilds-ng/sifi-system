# Connector and Deployment

## Trust boundaries

- Browser sessions are signed by the Node BFF. All tenant identity, plan, and scope decisions are derived server-side from that session and `public.tenant_subscriptions`.
- Connectors never send `tenant_id`, `plan_code`, or granted scopes. They receive a short-lived, single-use job from `sifi-commands` and return a result with a single-use result token.
- Python core never touches connector dispatch. Heavy agent work stays on `sifi-inbound` / `sifi-outbound`; connector commands use dedicated queues.
- Redis holds transient lease/result/rate/circuit state. Durable evidence is written only through `INSERT` into `public.audit_logs`.

## Handshake sequence

1. **Session**: frontend authenticates to Node BFF and receives a signed tenant session. The browser cannot choose its tenant in connector requests.
2. **Policy read**: `GET /api/connectors/policy` returns only the scopes/commands allowed by the tenant's current `plan_code` (`starter`: `status`; `growth`: `status`, `diagnostics`; `scale`: plus `deploy`).
3. **Lease issue**: `POST /api/connectors/lease` re-reads subscription status and plan. Inactive, canceled, past-due, or unknown tenants get `402 subscription_inactive`. Requested scopes are intersected with the plan; over-privileged requests get `403 scope_not_entitled`. The BFF generates `lease_id` and a random `lease_token`, stores only its SHA-256 hash in Redis with `SET NX EX 300`, and appends `connector.lease.issued` to `audit_logs`.
4. **Dispatch**: `POST /api/connectors/commands` re-checks subscription status and plan (so a downgrade after lease issue fails closed), checks the per-tenant circuit breaker, applies the per-tenant rate limit, then atomically consumes the lease via Lua only if the supplied token hash matches. The lease is single-use. Payload `tenant_id`/`scopes` are ignored; server values are put into the job.
5. **Queue split**: the BFF enqueues `sifi-commands` with `attempts: 1`, a server-derived tenant, allowlisted command, bounded args, timeout/output caps, and a one-time `result_token`. Heavy agent work remains on `sifi-inbound`/`sifi-outbound`.
6. **Execution**: the BFF-hosted connector worker runs `/opt/sifi/packaging/connector/executor.mjs` with `child_process.spawn(..., shell: false)`. The executor re-validates command, scope, and args, and maps them to fixed argv arrays. No shell string is ever built.
7. **Result**: the worker enqueues `sifi-command-results`, caches the result keyed by server-derived tenant and job id, and appends `connector.result.accepted`. An external connector can instead POST to `/api/connectors/results` with `job_id` and the one-time `result_token`; tenant identity is recovered from the token record, never from the body.
8. **Read**: the frontend polls `GET /api/connectors/results/:jobId` with its session. A result cached for another tenant is not visible.

## Threat and anti-cheat controls

| Threat | Control |
| --- | --- |
| Tenant spoofing in payload | `tenant_id` comes from signed session or result-token record; request-body tenant fields are ignored. |
| Scope escalation | Scopes are derived from current `plan_code` twice (lease and dispatch); each command has a single required scope; over-scoped leases are rejected. |
| Downgrade after lease | Dispatch re-reads subscription status/plan before consuming the lease; inactive/downgraded tenants fail closed with `402`/`403`. |
| Lease replay | Redis Lua compares SHA-256 token hash and `DEL`s the key atomically; TTL is 300s. |
| Result replay | Result token hash is stored with `SET NX EX 600` and consumed atomically; result body cannot choose tenant. |
| Shell injection | Allowlisted command names only; `spawn(..., shell: false)` with fixed argv arrays; args restricted to `[A-Za-z0-9_.:/@-]` and length caps. |
| Output/timeout abuse | 64 KiB combined stdout/stderr cap and 5s hard timeout in both worker and executor; over-cap output kills the child and marks result truncated. |
| Queue flooding | Per-tenant Redis key `sifi:rl:<tenant_id>:commands`, 30 commands/minute, `INCR` + first-hit `EXPIRE 60`. |
| Offline connector storms | Per-tenant circuit breaker `sifi:cb:<tenant_id>`: exponential backoff from 5s to 300s on executor failure; cleared on success. |
| Audit tampering | Node BFF role has `INSERT` but no `UPDATE`/`DELETE`/`TRUNCATE` on `audit_logs`; lease, dispatch, and result actions are append-only. |
| Cross-tenant result read | Result cache key includes server-derived tenant and is checked against the session tenant. |
| Secret leakage | Raw lease/result tokens are returned only to the authenticated caller, carried in transient queue data, never logged; Redis stores hashes. |

## Concurrent queue sizing

| Setting | Value |
| --- | --- |
| Command queue | `sifi-commands`, `attempts: 1`, `concurrency: 4` |
| Result queue | `sifi-command-results`, `attempts: 1` |
| Rate limit | 30 commands/minute per tenant, 60s fixed window |
| Circuit breaker | 5s base, exponential, 300s max, reset on first success |
| Lease TTL | 300s, single-use |
| Result token / cache TTL | 600s, single-use token |
| Command timeout | 5000ms hard kill |
| Output cap | 65536 bytes combined stdout/stderr per command |
| Queue retention | 200 completed/failed command and result jobs |

Bounded concurrency of 4 keeps connector execution isolated from inbound LLM jobs (`sifi-inbound`) and Telegram delivery (`sifi-outbound`, concurrency 2). Increase concurrency only together with the per-tenant rate limit and circuit-breaker thresholds.

## Deployment notes

- Use `packaging/install.sh` or the Debian scaffold. The compose file pins images, binds BFF/Postgres/Redis to loopback, and loads secrets from `0600 /etc/sifi/.env`.
- For the published `v0.2.0-agent` agent package (`sifi_0.1.0_amd64.deb`, SHA-256 `64cac52ab5740d9ea3e23f673beb42b0c63307d79d2da2ce5d719d314d6bf2af`), use the checksum-verified `VITE_SIFI_INSTALL_COMMAND` in `apps/web-proto/.env.example`, then run `sudo sifi-agent enroll`.
- `CONNECTOR_EXECUTOR` must point to a mounted, read-only copy of `packaging/connector/executor.mjs` inside the node-bff container. The self-host compose sets `/opt/sifi/packaging/connector/executor.mjs`.
- Connectors do not receive Postgres credentials and never call Python directly. All decision points remain in Node BFF.
- Migration `010_harden_ownership_rls.sql` must be applied before relying on tenant-cast RLS and append-only audit grants in production.
- Current gap: there is no external connector fleet/mTLS registry yet; the BFF-hosted executor is the supported execution path. `/api/connectors/results` is the scaffold for a future external connector.

## Slack channel flow

1. Slack posts to `POST /webhooks/slack`; Express raw-body middleware preserves the exact bytes for HMAC verification.
2. Node calls `verifySlackSignature` using `SLACK_SIGNING_SECRET`, `X-Slack-Request-Timestamp`, and `X-Slack-Signature`. Missing secret/headers, stale timestamp (>300s), or mismatched HMAC returns `401` before any parsing or queueing.
3. `url_verification` challenges are answered directly. Bot messages and message changed/deleted subtypes are ignored.
4. The event id is deduped with Redis key `sifi:evt:slack:<sha256(event_id)>` via `SET NX EX 86400`; duplicates get `200 deduped:true`.
5. Node resolves tenant/connection/plan through `public.resolve_slack_channel_context(channel_id)`, a narrow `SECURITY DEFINER` function that only returns active Slack bindings joined to active Slack channel connections and subscriptions. App roles get `EXECUTE` only; no cross-tenant table grants.
6. Subscription must be `trialing`/`active`, and plan must be `growth` (Pro) or `scale` (Enterprise). Starter tenants get `402`/`403` at binding creation, connect-session creation, and webhook dispatch.
7. Node enqueues `sifi-inbound` job `slack.message` with server-derived `tenant_id`, `channel_type: "slack"`, `channel_connection_id`, external user/channel ids, text, and link code, then acks `202` without calling Python synchronously.
8. Python core handles the job exactly like Telegram/web, writes only its owned tables, and publishes `sifi-outbound` with the same `channel_type`.
9. Node outbound worker reads the active Slack connection, decrypts its token with `CHANNEL_CREDENTIALS_KEY`, and posts to `https://slack.com/api/chat.postMessage` with `Authorization: Bearer <token>`. Delivery is fail-closed unless `SLACK_DELIVERY_ENABLED=true` is supplied by the orchestrator/secret store; otherwise the job returns `slack-dry-run`.

`.env` values are not read, written, or required by this change. `SLACK_SIGNING_SECRET` and `SLACK_DELIVERY_ENABLED` are expected from deployment secrets, not from the repository env file. Rust signature verification is the planned replacement for the Node HMAC check once profiling/security gate requires it.

## Phase 2 identity and billing contract

- `GET /api/auth/config` is public and reports `mode`, configured providers, and whether dev fallback is active. `GET /api/auth/me` is authenticated and returns server-resolved tenant, provider, role, and email.
- Clerk verification requires `CLERK_ISSUER` and `CLERK_JWKS_URL`; `CLERK_AUDIENCE` is checked when set. Auth0 verification requires `AUTH0_DOMAIN`; `AUTH0_ISSUER`, `AUTH0_JWKS_URL`, and `AUTH0_AUDIENCE` are optional overrides. Tokens must be RS256 JWTs with a valid `kid`, issuer, audience, `exp`, and `sub`. JWKS keys are cached for five minutes.
- `public.resolve_identity_tenant` maps verified `sub`/email to tenant membership and DB role. Email is used only when `email_verified` is true. Role and tenant can never be taken from request bodies or unverified claims.
- Dev/bootstrap compatibility: password login, registration, and `POST /api/auth/session` are available only when `NODE_ENV != production` and `DEV_AUTH_ENABLED != false`. They remain unavailable in production. BFF-issued SSO sessions carry a `src: "sso"` claim and are accepted in production; dev/bootstrap sessions carry `src: "bootstrap"` and are rejected there.
- `POST /webhooks/stripe` uses `express.raw`, requires `STRIPE_WEBHOOK_SECRET`, verifies the `t`/`v1` HMAC over `${t}.${rawBody}` in constant time, and rejects stale or malformed signatures with `401`. Event ids are deduped through `public.record_billing_event` before any plan mutation.
- Checkout and portal routes require an authenticated identity. `STRIPE_SECRET_KEY` plus `STRIPE_PRICE_STARTER`, `STRIPE_PRICE_GROWTH`, and `STRIPE_PRICE_SCALE` are required for live checkout. `APP_BASE_URL` controls return URLs.
- Stripe `checkout.session.completed`, `customer.subscription.*`, and `invoice.payment_failed` events sync `tenant_subscriptions.status`, `plan_code`, `max_channels`, customer/subscription ids, price id, and period end through `public.sync_billing_subscription`. Plan caps remain centralized in `planPolicy.ts`; bindings, connect sessions, and connector leases re-read the synced state and fail closed.
- The Vite dashboard remains the active frontend until cutover. It calls only Node BFF `/api/*` routes and now renders auth mode, subscription status, connector readiness, channel entitlement, and web chat. No Next.js app, Stripe key, Clerk secret, Auth0 secret, or Postgres credential is exposed to the browser.
