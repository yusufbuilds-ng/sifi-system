# SIFI - System Intelligence & Federated Ingress

SIFI routes incoming channel webhooks through a Node.js edge service, queues work in Redis (BullMQ), runs context-aware local inference in Python against Ollama, stores state in PostgreSQL, and sends replies back out through channel workers.

## How It Works

1. Channel ingress: External webhooks hit the Node.js BFF (/webhooks/telegram) and must pass secret-header verification before any job is queued.
2. Inbound queue: Validated events are pushed to Redis/BullMQ with a schema defined in contracts/queue_message.schema.json.
3. Core processing: The Python service pulls jobs, loads conversation/tenant context from PostgreSQL, calls the local Ollama model, and enqueues an outbound message job.
4. Outbound delivery: The Node.js outbound worker reads encrypted channel credentials from PostgreSQL, decrypts them in memory with the credentials key, and posts to the channel API over IPv4/pinned DNS.

## Services and Files

- docker-compose.yml: Container definitions for the BFF, Python core, PostgreSQL, and Redis.
- migrations/001_initial_schema.sql: Database tables for tenants, channel connections, and state.
- contracts/queue_message.schema.json: Payload contract between ingress, queue, and worker components.
- apps/node-bff/src/index.ts: Webhook receiver, auth check, and queue producer.
- apps/node-bff/src/outboundWorker.ts: Outbound BullMQ consumer and channel sender.
- apps/python-core/app/main.py: Queue consumer, context builder, and Ollama client.
- AGENTS.md and .opencode/agents/sifi-builder.md: Engineering rules for automated or assisted edits.

## Environment Variables

Store real values in a local .env file that stays untracked by Git.

- TELEGRAM_WEBHOOK_SECRET: Expected value for X-Telegram-Bot-Api-Secret-Token.
- CHANNEL_CREDENTIALS_KEY: Symmetric key used to encrypt and decrypt channel_connections rows.
- POSTGRES_DB, POSTGRES_USER, POSTGRES_PASSWORD: Database connection settings.
- REDIS_URL: Broker address for BullMQ queues.
- OLLAMA_BASE_URL: Reachable Ollama endpoint from the Python container (for example, host.docker.internal or loopback bridge).
- OLLAMA_MODEL: Model tag used for generation (for example, qwen:latest).
- LLM_TIMEOUT_SECONDS: Inference request timeout (defaulting around 60 seconds for local hardware).

## Setup and Verification

Start the stack:

  docker compose up -d

Check tracked files and ensure no secrets or scratch backups are staged:

  git status --short

Verify unauthenticated webhook requests are rejected (expect HTTP 401):

  curl -s -o /dev/null -w "%{http_code}\n" -X POST http://127.0.0.1:4000/webhooks/telegram

Confirm queue health by checking that outbound jobs complete and failed queues stay empty after a round-trip message.

## Security Rules

- Keep database, Redis, BFF, core, and Ollama ports bound to loopback (127.0.0.1) unless fronted by authenticated TLS ingress.
- Never commit .env, docker-compose.override.yml, backup files (.artifacts/, *.bak), tokens, or personal/developer aliases.
- Rotate bot tokens through @BotFather, re-encrypt stored credentials, and re-register webhooks before any non-local or shared use.
- Log HTTP status and provider error descriptions on failed outbound calls, never the full request URL containing a bot token.

## Current State

Baseline two-way Telegram routing, webhook rejection checks, local Ollama inference, and private GitHub hosting on main are in place. Remaining work is token rotation/re-encryption, structured non-2xx error logging in outboundWorker.ts, and multi-turn restart persistence checks.
