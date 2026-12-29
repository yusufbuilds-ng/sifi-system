from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping
from urllib.parse import urlparse

from .bot import SifiBot
from .config import load_config
from .router import DeterministicRouter


@dataclass(frozen=True)
class WebChatResult:
    ok: bool
    status: int
    answer: str
    route: str = ""
    reason: str = ""


class WebChatAdapter:
    """Minimal webchat-only transport. Delegates to existing v5 core; no Telegram wiring."""

    def __init__(self, *, bot_factory=None, router: DeterministicRouter | None = None, config=None):
        self.config = config or load_config()
        self.router = router or DeterministicRouter()
        self._bot_factory = bot_factory
        self._lock = threading.Lock()
        self._bot: SifiBot | None = None

    def _get_bot(self) -> SifiBot:
        with self._lock:
            if self._bot is None:
                # SifiBot owns BrainStore + ThinkingEngine(RAGIS) for the v6 DB.
                self._bot = self._bot_factory() if self._bot_factory is not None else SifiBot()
            return self._bot

    def close(self) -> None:
        with self._lock:
            if self._bot is not None:
                self._bot.close()
                self._bot = None

    def _allowed_sender(self, sender_id: str) -> bool:
        allowed = {str(x).strip() for x in (self.config.allowed_sender_ids or set()) if str(x).strip()}
        if not allowed:
            return True  # unset => local webchat mode allows default sender
        return str(sender_id or "").strip() in allowed

    @staticmethod
    def _plain(text: str) -> str:
        t = DeterministicRouter().ensure_plain_text(text)
        t = t.replace("\\n", " ").replace("\r", " ").replace("\n", " ")
        return " ".join(t.split()).strip()

    def _authorized(self, headers: Mapping[str, str]) -> bool:
        token = (self.config.webchat_token or "").strip()
        if not token:
            return True
        auth = str(headers.get("Authorization") or headers.get("authorization") or "").strip()
        bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        header_token = str(headers.get("X-Sifi-Token") or headers.get("x-sifi-token") or "").strip()
        provided = bearer or header_token
        import hmac
        return hmac.compare_digest(provided.encode(), token.encode())

    def handle_chat(self, payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None) -> WebChatResult:
        headers = headers or {}
        origin = headers.get("Origin") or headers.get("origin")
        if origin and origin not in self.config.webchat_allowed_origins:
            return WebChatResult(ok=False, status=403, answer="forbidden", reason="origin")
        if not self._authorized(headers):
            return WebChatResult(ok=False, status=401, answer="unauthorized", reason="invalid_auth")

        sender_id = str(payload.get("sender_id") or "webchat").strip() or "webchat"
        message = str(payload.get("message") or "").strip()
        if not self._allowed_sender(sender_id):
            return WebChatResult(ok=False, status=403, answer="forbidden", reason="sender_not_allowlisted")
        if not message:
            return WebChatResult(ok=False, status=400, answer="message is required", reason="empty_message")

        decision = self.router.decide(message)
        fast = self.router.respond(message)
        if decision.kind == "fast" and fast is not None:
            return WebChatResult(ok=True, status=200, answer=self._plain(fast), route=decision.name, reason=decision.reason)

        bot = self._get_bot()
        resp = bot.handle_message(message)
        return WebChatResult(
            ok=True,
            status=200,
            answer=str(resp.get("answer") or ""),
            route=str(resp.get("route") or "llm"),
            reason="delegated",
        )

    def health(self) -> dict[str, Any]:
        return {"ok": True, "service": "sifi-webchat", "db": self.config.brain_db_path}


CHAT_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sifi WebChat</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; max-width: 760px; }
    #log { border: 1px solid #ddd; padding: 12px; min-height: 220px; white-space: pre-wrap; }
    .row { display: flex; gap: 8px; margin-top: 12px; }
    input, button { font: inherit; padding: 8px; }
    input { flex: 1; }
    .meta { color: #666; font-size: 12px; margin-top: 8px; }
  </style>
</head>
<body>
  <h1>Sifi WebChat</h1>
  <div id="log"></div>
  <div class="row">
    <input id="msg" placeholder="Ask Sifi..." autocomplete="off" />
    <button id="send">Send</button>
  </div>
  <div class="meta">Local loopback UI. Fast-path replies are plain text.</div>
  <script>
    const log = document.getElementById('log');
    const msg = document.getElementById('msg');
    const send = document.getElementById('send');
    function add(line) { log.textContent += line + "\\n\\n"; log.scrollTop = log.scrollHeight; }
    async function go() {
      const text = msg.value.trim();
      if (!text) return;
      add("you: " + text);
      msg.value = '';
      try {
        const r = await fetch('/chat', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({sender_id: 'webchat', message: text})
        });
        const data = await r.json();
        add("sifi: " + (data.answer || data.error || 'no response'));
      } catch (e) {
        add("sifi: request failed");
      }
    }
    send.onclick = go;
    msg.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
  </script>
</body>
</html>
"""


def make_server(*, host: str | None = None, port: int | None = None, adapter: WebChatAdapter | None = None) -> ThreadingHTTPServer:
    cfg = (adapter.config if adapter else load_config())
    bind_host = host or cfg.webchat_host
    bind_port = int(port if port is not None else cfg.webchat_port)
    web = adapter or WebChatAdapter(config=cfg)

    class Handler(BaseHTTPRequestHandler):
        def _json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            if not body:
                return {}
            try:
                obj = json.loads(body.decode("utf-8"))
            except Exception:
                return None
            return obj if isinstance(obj, dict) else None

        def do_GET(self):  # noqa: N802
            path = urlparse(self.path).path
            if path == "/health":
                return self._json(200, web.health())
            if path in {"/", "/chat"}:
                raw = CHAT_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            return self._json(404, {"ok": False, "error": "not_found"})

        def do_POST(self):  # noqa: N802
            path = urlparse(self.path).path
            if path != "/chat":
                return self._json(404, {"ok": False, "error": "not_found"})
            payload = self._read_json()
            if payload is None:
                return self._json(400, {"ok": False, "error": "invalid_json"})
            result = web.handle_chat(payload, headers=dict(self.headers.items()))
            return self._json(result.status, {"ok": result.ok, "answer": result.answer, "route": result.route, "reason": result.reason})

        def log_message(self, fmt: str, *args: Any) -> None:  # quiet by default
            if os.getenv("SIFI_WEBCHAT_LOG") == "1":
                super().log_message(fmt, *args)

    return ThreadingHTTPServer((bind_host, bind_port), Handler)


def serve(*, host: str | None = None, port: int | None = None) -> None:
    server = make_server(host=host, port=port)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    serve()
