#!/bin/sh
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
POSTINST="$ROOT/packaging/deb/DEBIAN/postinst"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/bin" "$WORK/testroot"
cat > "$WORK/bin/systemctl" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$SIFI_SYSTEMCTL_LOG"
exit 0
STUB
chmod +x "$WORK/bin/systemctl"

export SIFI_STUB_LOG="$WORK/stub.log"
export SIFI_SYSTEMCTL_LOG="$WORK/systemctl.log"
export PATH="$WORK/bin:/usr/bin:/bin"
export DEBIAN_FRONTEND=noninteractive
export SIFI_TEST_ROOT="$WORK/testroot"
export SIFI_SERVER_URL="https://sifi-system.onrender.com"
export SIFI_ENROLLMENT_TOKEN="sifi_tok_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AAAAA"
export SIFI_ENROLL_TOKEN="$SIFI_ENROLLMENT_TOKEN"

sh "$POSTINST" > "$WORK/out.txt" 2> "$WORK/err.txt"

if grep -q "$SIFI_ENROLLMENT_TOKEN" "$WORK/out.txt" "$WORK/err.txt"; then
  echo "FAIL: raw enrollment token leaked" >&2
  exit 1
fi
test -f "$WORK/testroot/etc/sifi-agent/agent.env"
test "$(stat -c '%a' "$WORK/testroot/etc/sifi-agent/agent.env")" = "600"
grep -q "^daemon-reload$" "$SIFI_SYSTEMCTL_LOG"
if grep -qE "^(enable|start|restart|reload) " "$SIFI_SYSTEMCTL_LOG"; then
  echo "FAIL: postinst enabled or started the service" >&2
  exit 1
fi
if grep -qiE "enroll|token" "$WORK/out.txt" "$WORK/err.txt"; then
  echo "FAIL: postinst printed enrollment instructions or token references" >&2
  exit 1
fi

printf 'SIFI_AGENT_HOST_SECRET=sifi_host_existing\n' > "$WORK/testroot/etc/sifi-agent/agent.env"
: > "$SIFI_SYSTEMCTL_LOG"
sh "$POSTINST" > "$WORK/out2.txt" 2> "$WORK/err2.txt"
grep -q "SIFI_AGENT_HOST_SECRET=sifi_host_existing" "$WORK/testroot/etc/sifi-agent/agent.env"
grep -q "^daemon-reload$" "$SIFI_SYSTEMCTL_LOG"

grep -q "^# No debconf prompts" "$ROOT/packaging/deb/DEBIAN/templates"
echo "POSTINST_OK"
