#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  printf '%s\n' "Run this installer as root." >&2
  exit 1
fi

command -v docker >/dev/null || { printf '%s\n' "docker is required" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { printf '%s\n' "docker compose plugin is required" >&2; exit 1; }

SIFI_VERSION="${SIFI_VERSION:-0.1.0}"
SIFI_INSTALL_DIR="${SIFI_INSTALL_DIR:-/opt/sifi}"
SIFI_ETC_DIR="${SIFI_ETC_DIR:-/etc/sifi}"
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
fi
SIFI_SOURCE_DIR="${SIFI_SOURCE_DIR:-${SCRIPT_DIR:-/opt/sifi/packaging}}"
SIFI_NODE_IMAGE="${SIFI_NODE_IMAGE:-sifi/node-bff:${SIFI_VERSION}}"
SIFI_CORE_IMAGE="${SIFI_CORE_IMAGE:-sifi/python-core:${SIFI_VERSION}}"
SIFI_POSTGRES_IMAGE="${SIFI_POSTGRES_IMAGE:-pgvector/pgvector:pg16}"
SIFI_REDIS_IMAGE="${SIFI_REDIS_IMAGE:-redis:7-alpine}"

for f in docker-compose.selfhost.yml .env.example; do
  [[ -f "$SIFI_SOURCE_DIR/$f" ]] || { printf '%s\n' "missing $SIFI_SOURCE_DIR/$f" >&2; exit 1; }
done

install -d -m 0755 "$SIFI_INSTALL_DIR" "$SIFI_ETC_DIR"
install -m 0644 "$SIFI_SOURCE_DIR/docker-compose.selfhost.yml" "$SIFI_INSTALL_DIR/docker-compose.selfhost.yml"

if [[ -f "$SIFI_SOURCE_DIR/.env" ]]; then
  install -m 0600 "$SIFI_SOURCE_DIR/.env" "$SIFI_ETC_DIR/.env"
elif [[ ! -f "$SIFI_ETC_DIR/.env" ]]; then
  install -m 0600 "$SIFI_SOURCE_DIR/.env.example" "$SIFI_ETC_DIR/.env"
fi
chmod 0600 "$SIFI_ETC_DIR/.env"

if [[ -f "$SIFI_SOURCE_DIR/systemd/sifi.service" ]]; then
  install -m 0644 "$SIFI_SOURCE_DIR/systemd/sifi.service" /etc/systemd/system/sifi.service
  if command -v systemctl >/dev/null; then
    systemctl daemon-reload
    systemctl enable sifi.service >/dev/null
  fi
fi

export SIFI_NODE_IMAGE SIFI_CORE_IMAGE SIFI_POSTGRES_IMAGE SIFI_REDIS_IMAGE
docker compose --env-file "$SIFI_ETC_DIR/.env" -f "$SIFI_INSTALL_DIR/docker-compose.selfhost.yml" pull
docker compose --env-file "$SIFI_ETC_DIR/.env" -f "$SIFI_INSTALL_DIR/docker-compose.selfhost.yml" up -d --remove-orphans

printf '%s\n' "Sifi installed. Edit $SIFI_ETC_DIR/.env then restart with: systemctl restart sifi"
