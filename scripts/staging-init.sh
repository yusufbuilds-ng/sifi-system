#!/bin/sh
# Fresh staging clusters only. Never run this bootstrap on an existing database.
(
set -eu
[ "$POSTGRES_DB" = sifi_stage ] && [ -z "${PGHOST:-}" ] || exit 1
stage_sql() { psql -X -U postgres -d sifi_stage -v ON_ERROR_STOP=1 "$@"; }
[ "$(stage_sql -Atc "SELECT to_regclass('public.tenants') IS NULL")" = t ] || exit 1
for migration in /stage-sql/*.sql; do
  case "$migration" in
    */003_*) # Replace the legacy psql rotation block with staging-only passwords.
      stage_sql <<'SQL'
\getenv node_pw STAGE_NODE_PASSWORD
\getenv core_pw STAGE_CORE_PASSWORD
ALTER ROLE sifi_node PASSWORD :'node_pw';
ALTER ROLE sifi_python PASSWORD :'core_pw';
SQL
      continue ;;
    */017_*) # 015 declared a different result type.
      stage_sql -c 'DROP FUNCTION public.resolve_tenant_auth_token(text)' ;;
  esac
  stage_sql -f "$migration"
done
)
