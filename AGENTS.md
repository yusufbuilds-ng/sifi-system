# Sifi Enterprise — Repo Rules
- `docker-compose.yml`: Runs `postgres` (pgvector:pg16), `redis` (7-alpine, noeviction), `node-bff`, and `python-core`.
- `migrations/001_initial_schema.sql`: Source of truth for tables, RLS, `sifi_node`, and `sifi_python`.
- `contracts/queue_message.schema.json`: Shared contract between Node producer and Python worker.
- Start command: `docker compose up --build --watch`
- Never commit `.env` or secrets.
