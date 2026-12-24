#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEB_DIR="$ROOT/packaging/deb"
VERSION="${VERSION:-0.1.0}"
ARCH="${ARCH:-amd64}"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"
PKG_NAME="sifi_${VERSION}_${ARCH}"
STAGE="$OUT_DIR/$PKG_NAME"

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "dpkg-deb is required to build the .deb" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/local/bin" "$STAGE/lib/systemd/system" "$STAGE/opt/sifi" "$STAGE/etc/sifi-agent"

if [ -n "${SIFI_AGENT_BIN:-}" ]; then
  install -m 0755 "$SIFI_AGENT_BIN" "$STAGE/usr/local/bin/sifi-aws-agent"
else
  cargo build --release --manifest-path "$ROOT/apps/sifi-agent/Cargo.toml"
  install -m 0755 "$ROOT/apps/sifi-agent/target/release/sifi-aws-agent" "$STAGE/usr/local/bin/sifi-aws-agent"
fi
ln -sf sifi-aws-agent "$STAGE/usr/local/bin/sifi-agent"

install -m 0644 "$DEB_DIR/lib/systemd/system/sifi.service" "$STAGE/lib/systemd/system/sifi.service"
install -m 0644 "$DEB_DIR/opt/sifi/docker-compose.selfhost.yml" "$STAGE/opt/sifi/docker-compose.selfhost.yml"
install -m 0600 "$DEB_DIR/opt/sifi/.env.example" "$STAGE/opt/sifi/.env.example"

install -m 0644 "$DEB_DIR/DEBIAN/control" "$STAGE/DEBIAN/control"
install -m 0755 "$DEB_DIR/DEBIAN/postinst" "$STAGE/DEBIAN/postinst"
install -m 0644 "$DEB_DIR/DEBIAN/conffiles" "$STAGE/DEBIAN/conffiles"
install -m 0644 "$DEB_DIR/DEBIAN/templates" "$STAGE/DEBIAN/templates"
install -m 0640 /dev/null "$STAGE/etc/sifi-agent/agent.env"

dpkg-deb --build --root-owner-group "$STAGE" "$OUT_DIR/${PKG_NAME}.deb"
echo "built: $OUT_DIR/${PKG_NAME}.deb"
