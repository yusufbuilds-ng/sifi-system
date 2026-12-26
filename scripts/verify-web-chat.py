#!/usr/bin/env python3
import argparse
import hashlib
import hmac
import http.server
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

REDACT_ENV_VALUES = (
    "WEB_CHAT_TOKEN",
    "WEB_ACTION_WEBHOOK_SECRET",
    "DATABASE_URL",
    "REDIS_URL",
    "SESSION_SIGNING_SECRET",
)


def redact(text: str) -> str:
    out = text or ""
    for name in REDACT_ENV_VALUES:
        val = os.getenv(name, "").strip()
        if len(val) >= 6:
            out = out.replace(val, "[REDACTED]")
    out = re.sub(r"Bearer\s+[A-Za-z0-9._\-]+", "Bearer [REDACTED]", out, flags=re.I)
    out = re.sub(r"\b(?:postgres(?:ql)?|rediss?):\/\/[^\s\"'<>]+", "[REDACTED_URL]", out, flags=re.I)
    out = re.sub(r"\b(password|passwd|pwd|secret|token|api[_-]?key)\s*=\s*[^\s;,'\"]+", r"\1=[REDACTED]", out, flags=re.I)
    out = re.sub(r"\bX-Sifi-Signature:\s*[0-9a-f]{64}\b", "X-Sifi-Signature: [REDACTED]", out, flags=re.I)
    return out


def log(message: str) -> None:
    print(redact(message), flush=True)


def api_request(base_url: str, path: str, token: str):
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"}, method="GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw) if raw else {}


def post_chat(base_url: str, token: str, text: str):
    url = base_url.rstrip("/") + "/api/chat"
    data = json.dumps({"text": text}).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "text/event-stream",
    }
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.status, resp.headers.get("Content-Type") or "", resp.read().decode("utf-8")


def start_webhook_listener(secret: str, port: int, host: str, results: dict):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length)
            sig = self.headers.get("X-Sifi-Signature") or ""
            expected = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
            results["received"] = results.get("received", 0) + 1
            results["valid"] = bool(sig) and hmac.compare_digest(sig, expected)
            results["event"] = self.headers.get("X-Sifi-Event") or ""
            self.send_response(200 if results["valid"] else 401)
            self.end_headers()
            self.wfile.write(b'{"ok":true}' if results["valid"] else b'{"ok":false}')

        def log_message(self, _fmt, *_args):
            return

    server = http.server.ThreadingHTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify web-chat POST /api/chat -> GET /api/chat/messages")
    parser.add_argument("--dry-run", action="store_true", help="Print redacted plan without network calls")
    parser.add_argument("--local", action="store_true", help="Use local BFF defaults (http://127.0.0.1:4000)")
    parser.add_argument("--base-url", default=None, help="Override base URL (or WEB_CHAT_BASE_URL)")
    parser.add_argument("--token-file", default=None, help="Read bearer token from file (or WEB_CHAT_TOKEN)")
    parser.add_argument("--token", default=None, help="Bearer token (prefer WEB_CHAT_TOKEN or --token-file)")
    parser.add_argument("--text", default=None, help="Message text (or WEB_CHAT_TEXT)")
    parser.add_argument("--attempts", type=int, default=int(os.getenv("WEB_CHAT_POLL_ATTEMPTS", "12")))
    parser.add_argument("--interval", type=float, default=float(os.getenv("WEB_CHAT_POLL_INTERVAL", "1.0")))
    parser.add_argument("--listen-webhook", action="store_true", help="Receive and verify X-Sifi-Signature locally")
    parser.add_argument("--webhook-host", default="127.0.0.1")
    parser.add_argument("--webhook-port", type=int, default=int(os.getenv("WEB_CHAT_WEBHOOK_PORT", "8791")))
    args = parser.parse_args()

    default_base = "http://127.0.0.1:4000" if args.local else "https://sifi-system.netlify.app"
    base_url = args.base_url or os.getenv("WEB_CHAT_BASE_URL") or default_base
    token = args.token
    if not token and args.token_file:
        with open(args.token_file, "r", encoding="utf-8") as fh:
            token = fh.read().strip()
    if not token:
        token = os.getenv("WEB_CHAT_TOKEN", "")
    text = args.text or os.getenv("WEB_CHAT_TEXT") or "SIFI web chat verification"
    secret = os.getenv("WEB_ACTION_WEBHOOK_SECRET", "").strip()

    if args.dry_run:
        log(f"DRY RUN base_url={base_url} local={args.local} token_present={bool(token)}")
        log(f"DRY RUN text={text!r} attempts={args.attempts} interval={args.interval}")
        log(f"DRY RUN webhook_listener={args.listen_webhook} webhook_secret_present={bool(secret)}")
        return 0

    if not token:
        log("FAIL: missing bearer token (set WEB_CHAT_TOKEN or --token-file)")
        return 1

    results: dict = {}
    server = None
    if args.listen_webhook:
        if not secret:
            log("FAIL: --listen-webhook requires WEB_ACTION_WEBHOOK_SECRET")
            return 1
        server = start_webhook_listener(secret, args.webhook_port, args.webhook_host, results)
        log(f"Webhook listener ready on http://{args.webhook_host}:{args.webhook_port} (set WEB_ACTION_WEBHOOK_URL externally)")

    try:
        status, content_type, sse = post_chat(base_url, token, text)
        log(f"POST /api/chat -> {status}")
        if status != 200 or "text/event-stream" not in content_type:
            log(f"FAIL: expected 200 text/event-stream, got {status} {content_type}")
            return 1
        if "event: error" in sse or "event: done" not in sse:
            log("FAIL: chat stream did not complete cleanly")
            return 1
        log("accepted SSE stream event:done")

        for attempt in range(1, max(1, args.attempts) + 1):
            status, data = api_request(base_url, "/api/chat/messages", token)
            if status != 200:
                log(f"FAIL: GET /api/chat/messages -> {status}")
                return 1
            messages = data.get("messages") or []
            matched = [m for m in messages if m.get("content") == text]
            log(f"poll {attempt}/{args.attempts}: messages={len(messages)} matched={len(matched)}")
            if matched:
                log("PASS: user turn persisted")
                if args.listen_webhook:
                    deadline = time.monotonic() + 1.5
                    while not results.get("received") and time.monotonic() < deadline:
                        time.sleep(0.05)
                    log(f"webhook_events={results.get('received', 0)} valid={results.get('valid')} event={results.get('event', '')}")
                    if results.get("received") and not results.get("valid"):
                        log("FAIL: dispatched webhook signature invalid")
                        return 1
                return 0
            time.sleep(max(0.0, args.interval))

        log(f"FAIL: user turn not observed for job_id={job_id} after {args.attempts} polls")
        return 1
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        log(f"FAIL: HTTP {exc.code}: {body[:300]}")
        return 1
    except Exception as exc:
        log(f"FAIL: {type(exc).__name__}: {str(exc)[:300]}")
        return 1
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    sys.exit(main())
