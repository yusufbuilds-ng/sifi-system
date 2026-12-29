from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Mapping

from .config import load_config
from .router import DeterministicRouter
from .redact import redact_text


@dataclass(frozen=True)
class TransportResult:
    ok: bool
    status: int
    text: str
    reason: str = ""
    route: str = ""


class TelegramWebhookAdapter:
    """Telegram/webhook transport adapter.

    Security/behavior boundaries:
    - Enforces sender allowlist before any DB/model work.
    - Fast-path replies are routed by DeterministicRouter only (no DB/model/provider calls).
    - Fast-path replies are plain text and literal "\\n" sequences are stripped.
    - Non-fast-path messages delegate to SifiBot (v5 core).
    """

    def __init__(self, *, bot_factory=None, router: DeterministicRouter | None = None, config=None, membership=None):
        self.membership = membership
        self.config = config or load_config()
        self.router = router or DeterministicRouter()
        self._bot_factory = bot_factory

    def _bot(self):
        if self._bot_factory is not None:
            return self._bot_factory()
        from .bot import SifiBot

        return SifiBot()

    def _is_allowed_sender(self, sender_id: str) -> bool:
        allowed = {str(x).strip() for x in (self.config.allowed_sender_ids or set()) if str(x).strip()}
        if not allowed:
            return False
        return str(sender_id or "").strip() in allowed

    @staticmethod
    def _extract_sender_and_text(payload: Mapping[str, Any]) -> tuple[str, str]:
        # Telegram webhook shape
        msg = payload.get("message") if isinstance(payload.get("message"), Mapping) else None
        if msg is None and isinstance(payload.get("edited_message"), Mapping):
            msg = payload.get("edited_message")
        if isinstance(msg, Mapping):
            frm = msg.get("from") if isinstance(msg.get("from"), Mapping) else {}
            sender = str(frm.get("id") or "").strip()
            text = str(msg.get("text") or msg.get("caption") or "")
            return sender, text
        # Generic webhook shape
        sender = str(payload.get("sender_id") or payload.get("user_id") or payload.get("from") or "").strip()
        text = str(payload.get("text") or payload.get("message") or "")
        return sender, text

    @staticmethod
    def _plain_fast_text(text: str) -> str:
        # Deterministic plain-text sanitizer for fast-path transport replies.
        t = DeterministicRouter().ensure_plain_text(text)
        # Explicitly strip literal backslash-n sequences as requested.
        t = t.replace("\\n", " ").replace("\r", " ").replace("\n", " ")
        return " ".join(t.split()).strip()

    def handle_webhook(self, payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None) -> TransportResult:
        headers = headers or {}
        secret = (self.config.webhook_secret or "").strip()
        if secret:
            provided = str(headers.get("x-sifi-webhook-secret") or headers.get("X-Sifi-Webhook-Secret") or "").strip()
            import hmac
            if not hmac.compare_digest(provided.encode(), secret.encode()):
                return TransportResult(ok=False, status=401, text="unauthorized", reason="invalid_webhook_secret")

        sender_id, text = self._extract_sender_and_text(payload)
        # Allowlist gate BEFORE any DB/model work.
        if not self._is_allowed_sender(sender_id):
            return TransportResult(ok=False, status=403, text="forbidden", reason="sender_not_allowlisted")

        msg = payload.get("message") or {}
        chat = msg.get("chat") or {}
        if (not secret or not sender_id.isascii() or not sender_id.isdecimal() or sender_id.startswith("0")
                or chat.get("type") != "private" or str(chat.get("id")) != sender_id
                or not self.membership or self.membership(sender_id) not in ("admin","owner","member")):
            return TransportResult(ok=False,status=403,text="forbidden",reason="membership_required")
        message = str(text or "").strip()
        if not message:
            return TransportResult(ok=False, status=400, text="empty message", reason="empty_message")

        decision = self.router.decide(message)
        fast = self.router.respond(message)
        if decision.kind == "fast" and fast is not None:
            return TransportResult(ok=True, status=200, text=self._plain_fast_text(fast), reason=decision.reason, route=decision.name)

        # Stateful conversations require the tenant-scoped queue worker.
        return TransportResult(ok=False,status=403,text="forbidden",reason="use_scoped_worker")


def handle_telegram_webhook(payload: Mapping[str, Any], *, headers: Mapping[str, str] | None = None) -> dict[str, Any]:
    result = TelegramWebhookAdapter().handle_webhook(payload, headers=headers)
    return {"ok": result.ok, "status": result.status, "text": result.text, "reason": result.reason, "route": result.route}
