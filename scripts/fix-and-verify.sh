#!/usr/bin/env bash
set -euo pipefail

cd "$HOME/sifi"

# 1. Load .env safely without executing values
set -a
while IFS= read -r line || [[ -n "$line" ]]; do
  s="${line#"${line%%[![:space:]]*}"}"
  [[ -z "$s" || "${s:0:1}" == "#" || "$s" != *=* ]] && continue
  k="${s%%=*}"
  v="${s#*=}"
  k="${k%"${k##*[![:space:]]}"}"
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  v="${v%\"}"; v="${v#\"}"
  v="${v%\'}"; v="${v#\'}"
  export "$k=$v"
done < .env
set +a

: "${TELEGRAM_BOT_TOKEN:?Missing TELEGRAM_BOT_TOKEN in .env}"
: "${TELEGRAM_WEBHOOK_SECRET:?Missing TELEGRAM_WEBHOOK_SECRET in .env}"

# 2. Ensure compose defaults exist in .env without warnings
for k in DEFAULT_CHANNEL_CONNECTION_ID DEFAULT_TENANT_ID SESSION_BOOTSTRAP_KEY; do
  grep -q "^${k}=" .env || echo "${k}=" >> .env
done

# 3. Sync UFW rule with live sifi_default subnet
SUBNET="$(docker network inspect sifi_default --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')"
if [[ -n "$SUBNET" ]]; then
  sudo ufw allow from "$SUBNET" to any port 11434 proto tcp comment "sifi compose ollama" >/dev/null || true
fi

# 4. Verify local services and container -> Ollama inference
curl -fsS --max-time 5 http://127.0.0.1:4000/health >/dev/null
docker compose exec -T python-core python3 -c '
import json, urllib.request
req = urllib.request.Request(
    "http://host.docker.internal:11434/api/generate",
    data=json.dumps({
        "model": "local/qwen2.5-coder-3b:latest",
        "prompt": "Reply with OK only.",
        "stream": False,
        "keep_alive": "15m",
    }).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=30) as r:
    data = json.loads(r.read().decode())
assert "OK" in data.get("response", ""), data
print("OLLAMA_OK:", data.get("model"))
'

# 5. Reuse active ngrok tunnel if already up, otherwise restart with a 60s window
NGROK_URL="$(curl -fsS http://127.0.0.1:4040/api/tunnels 2>/dev/null | python3 -c '
import sys, json
for t in json.load(sys.stdin).get("tunnels", []):
    if t.get("proto") == "https":
        print(t.get("public_url", ""))
        break
' || true)"

if [[ -z "$NGROK_URL" ]]; then
  pkill -f "ngrok http 4000" >/dev/null 2>&1 || true
  nohup ngrok http 4000 --log=stdout >/tmp/ngrok-sifi.log 2>&1 </dev/null &
  for _ in $(seq 1 120); do
    NGROK_URL="$(curl -fsS http://127.0.0.1:4040/api/tunnels 2>/dev/null | python3 -c '
import sys, json
for t in json.load(sys.stdin).get("tunnels", []):
    if t.get("proto") == "https":
        print(t.get("public_url", ""))
        break
' || true)"
    [[ -n "$NGROK_URL" ]] && break
    sleep 0.5
  done
fi

if [[ -z "$NGROK_URL" ]]; then
  echo "NGROK_LOG:"
  tail -n 30 /tmp/ngrok-sifi.log || true
  exit 1
fi
echo "NGROK_URL=$NGROK_URL"

# 6. Sync Telegram webhook to the live tunnel URL
python3 - <<PY
import json, urllib.request
base = f"https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}"
def tg(method, payload):
    req = urllib.request.Request(
        f"{base}/{method}",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())

print("setWebhook:", tg("setWebhook", {
    "url": "${NGROK_URL}/webhooks/telegram",
    "secret_token": "${TELEGRAM_WEBHOOK_SECRET}",
    "allowed_updates": ["message", "my_chat_member"],
}))
print("getWebhookInfo:", json.dumps(tg("getWebhookInfo", {}).get("result", {}), indent=2))
PY

# 7. Smoke test local ingress directly
curl -fsS --max-time 10 -X POST http://127.0.0.1:4000/webhooks/telegram \
  -H "Content-Type: application/json" \
  -H "X-Telegram-Bot-Api-Secret-Token: ${TELEGRAM_WEBHOOK_SECRET}" \
  -d '{"update_id":999000112,"message":{"message_id":2,"date":1766266800,"chat":{"id":-1005736809426,"type":"supergroup","title":"Sifi Group test"},"from":{"id":8463138603,"is_bot":false,"first_name":"Semilore"},"text":"sifi-smoke-20261220-3: ping from supergroup"}}'
echo

# 8. Inspect repo state before committing
git status -s
