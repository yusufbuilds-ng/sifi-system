#!/bin/sh
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
POSTINST="$ROOT/packaging/deb/DEBIAN/postinst"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/bin" "$WORK/testroot"
cat > "$WORK/bin/sifi-agent" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$SIFI_STUB_LOG"
printf 'env=%s\n' "${SIFI_ENROLLMENT_TOKEN:-}" >> "$SIFI_STUB_LOG"
for arg in "$@"; do LAST_ARG="$arg"; done
if [ "${1:-}" = "probe" ]; then
  printf '{"schema_version":3,"os":{"id":"ubuntu"},"security":{"findings":[]}}\n' > "$LAST_ARG"
elif [ "${1:-}" = "enroll" ]; then
  printf 'SIFI_AGENT_HOST_SECRET=sifi_host_testsecret\n' > "$ROOT_PREFIX/etc/sifi-agent/agent.env"
fi
exit 0
STUB
chmod +x "$WORK/bin/sifi-agent"
printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/systemctl"
chmod +x "$WORK/bin/systemctl"

export SIFI_STUB_LOG="$WORK/stub.log"
export PATH="$WORK/bin:$PATH"
export DEBIAN_FRONTEND=noninteractive
export SIFI_TEST_ROOT="$WORK/testroot"
export SIFI_SERVER_URL="https://sifi-system.onrender.com"
TOKEN="sifi_tok_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AAAAA"
export SIFI_ENROLLMENT_TOKEN="$TOKEN"
export ROOT_PREFIX="$WORK/testroot"

sh "$POSTINST" > "$WORK/out.txt" 2> "$WORK/err.txt"

if grep -q "$TOKEN" "$WORK/out.txt" "$WORK/err.txt" || grep -q "^enroll .*$TOKEN" "$SIFI_STUB_LOG"; then
  echo "FAIL: raw enrollment token leaked" >&2
  exit 1
fi
test -f "$WORK/testroot/etc/sifi-agent/agent.env"
test -f "$WORK/testroot/var/lib/sifi-agent/probe.json"
grep -q "^probe --pretty" "$SIFI_STUB_LOG"
grep -q "^enroll --server https://sifi-system.onrender.com" "$SIFI_STUB_LOG"
grep -q "env=$TOKEN" "$SIFI_STUB_LOG"

: > "$SIFI_STUB_LOG"
sh "$POSTINST" > "$WORK/out2.txt" 2> "$WORK/err2.txt"
if grep -q "^enroll " "$SIFI_STUB_LOG"; then
  echo "FAIL: postinst re-enrolled over existing lease" >&2
  exit 1
fi
if grep -q "to enroll this host" "$WORK/out2.txt"; then
  echo "FAIL: postinst printed enroll hint despite existing lease" >&2
  exit 1
fi

HINT_ROOT="$WORK/hintroot"
mkdir -p "$HINT_ROOT"
: > "$SIFI_STUB_LOG"
SIFI_TEST_ROOT="$HINT_ROOT" ROOT_PREFIX="$HINT_ROOT" SIFI_ENROLLMENT_TOKEN="" sh "$POSTINST" > "$WORK/out3.txt" 2> "$WORK/err3.txt"
grep -q "sudo sifi-agent enroll --server https://sifi-system.onrender.com --token <ENROLLMENT_TOKEN>" "$WORK/out3.txt"
if grep -q "^enroll " "$SIFI_STUB_LOG"; then
  echo "FAIL: postinst attempted enrollment without a token" >&2
  exit 1
fi

mkdir -p "$WORK/legacy-bin" "$WORK/legacyroot"
cp "$WORK/bin/sifi-agent" "$WORK/legacy-bin/sifi-aws-agent"
: > "$SIFI_STUB_LOG"
PATH="$WORK/legacy-bin:$WORK/bin:/usr/bin:/bin" SIFI_TEST_ROOT="$WORK/legacyroot" ROOT_PREFIX="$WORK/legacyroot" SIFI_ENROLLMENT_TOKEN="" sh "$POSTINST" > "$WORK/out4.txt" 2> "$WORK/err4.txt"
grep -q "^probe --pretty" "$SIFI_STUB_LOG"
grep -q "sudo sifi-agent enroll" "$WORK/out4.txt"
echo "POSTINST_OK"
