from __future__ import annotations

import os
import re
from typing import Any

from .db import valid_uuid

SENSITIVE_KEY_RE = re.compile(r"(api[_-]?key|token|secret|password|authorization|cookie)", re.I)
B64ISH_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/_-]{120,}={0,2}(?![A-Za-z0-9+/=])")
CREDENTIAL_URL_RE = re.compile(r"\b(?:postgres(?:ql)?|rediss?):\/\/[^\s\"'<>]+", re.I)
KEY_VALUE_SECRET_RE = re.compile(
    r"\b(password|passwd|pwd|secret|token|api[_-]?key)\s*=\s*[^\s;,'\"]+", re.I
)


class TenantIsolationError(ValueError):
    pass


def require_tenant_id(value: object, *, field: str = "tenant_id") -> str:
    tenant_id = valid_uuid(value)
    if not tenant_id:
        raise TenantIsolationError(f"Missing or invalid {field}")
    return tenant_id


def require_channel_connection_id(value: object) -> str:
    conn_id = valid_uuid(value)
    if not conn_id:
        raise TenantIsolationError("Missing or invalid channel_connection_id")
    return conn_id


def validate_inbound_payload(data: dict[str, Any]) -> dict[str, str]:
    if not isinstance(data, dict):
        raise TenantIsolationError("Invalid inbound payload")
    tenant_id = require_tenant_id(data.get("tenant_id"))
    channel_connection_id = require_channel_connection_id(data.get("channel_connection_id"))
    channel_type = str(data.get("channel_type") or data.get("provider") or "").strip().lower()
    if channel_type not in {"telegram", "slack", "web", "discord", "whatsapp", "connector"}:
        raise TenantIsolationError("Missing or invalid channel_type")
    external_user_id = str(data.get("external_user_id") or "").strip()[:128] or "unknown"
    external_chat_id = str(data.get("external_chat_id") or "").strip()[:128]
    if not external_chat_id:
        raise TenantIsolationError("Missing external_chat_id")
    job_id = str(data.get("job_id") or data.get("event_id") or "").strip()[:128]
    return {
        "tenant_id": tenant_id,
        "channel_connection_id": channel_connection_id,
        "channel_type": channel_type,
        "external_user_id": external_user_id,
        "external_chat_id": external_chat_id,
        "job_id": job_id,
    }


def redact_secrets(text: str, *, limit: int = 4000) -> str:
    if not text:
        return ""
    for name in (
        "WEB_ACTION_WEBHOOK_SECRET",
        "SESSION_SIGNING_SECRET",
        "CHANNEL_CREDENTIALS_KEY",
        "TELEGRAM_WEBHOOK_SECRET",
        "TELEGRAM_BOT_TOKEN",
        "GROQ_API_KEY",
        "LLM_API_KEY",
        "DATABASE_URL",
        "REDIS_URL",
    ):
        value = os.getenv(name, "").strip()
        if len(value) >= 8:
            text = text.replace(value, "[REDACTED]")
    text = re.sub(r"(?i)\b(?:sifi_(?:tok|enroll|host)_|gsk_|sk-)[\w-]+", "[REDACTED]", text)
    text = re.sub(r"(?i)\b[\w-]{0,80}(?:password|secret|token|key|cookie|authorization)\s*[:=]\s*[^,;\n]+", "[REDACTED]", text)
    redacted = re.sub(r"Bearer\s+[A-Za-z0-9._\-]+", "Bearer [REDACTED]", text, flags=re.I)
    redacted = CREDENTIAL_URL_RE.sub("[REDACTED_URL]", redacted)
    redacted = re.sub(r"(sk|gsk)_[A-Za-z0-9_\-]{8,}", "[REDACTED_KEY]", redacted)
    redacted = re.sub(r"bot\d+:[A-Za-z0-9_-]+", "bot[REDACTED]", redacted)
    redacted = KEY_VALUE_SECRET_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", redacted)
    return redacted[:limit]


def prune_tool_output(value: Any, *, depth: int = 0, max_items: int = 20) -> Any:
    if depth > 4:
        return "[pruned]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for i, (k, v) in enumerate(value.items()):
            if i >= max_items:
                out["__pruned__"] = f"{len(value) - max_items} more keys"
                break
            key = str(k)[:64]
            if SENSITIVE_KEY_RE.search(key):
                out[key] = "[REDACTED]"
            else:
                out[key] = prune_tool_output(v, depth=depth + 1, max_items=max_items)
        return out
    if isinstance(value, list):
        items = [prune_tool_output(v, depth=depth + 1, max_items=max_items) for v in value[:max_items]]
        if len(value) > max_items:
            items.append(f"[+{len(value) - max_items} more items]")
        return items
    if isinstance(value, str):
        if len(value) > 500 and ("data:image" in value[:50].lower() or B64ISH_RE.search(value)):
            return f"[redacted_binary:{len(value)} chars]"
        return redact_secrets(value, limit=1200)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_secrets(str(value), limit=500)


def external_data(value: Any, limit: int = 1500) -> str:
    """Serialize external facts for non-system messages only."""
    import json
    return redact_secrets(json.dumps(prune_tool_output(value), ensure_ascii=True, default=str), limit=limit)


def chat_text(value: str) -> str:
    if re.search(r"</?(?:tool_call|function_call|tool_use)>|(?:[\"']?(?:action|tool_calls?|function_call|action_input)[\"']?\s*[:=])", value, re.I):
        return "Tool data hidden. No execution confirmed."
    return redact_secrets(value)


def looks_like_pasted_code(value: object) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    return bool(
        re.match(r"^```", text)
        or re.search(r"(?:^|[\n;|])\s*(?:#!|sudo\b|systemctl\b|service\b|docker\b|kubectl\b|psql\b|mysql\b|bash\b|sh\b|python(?:3)?\b|node\b|npm\b|curl\b|wget\b|apt(?:-get)?\b|dnf\b|yum\b|rm\b|cat\b|grep\b|find\b)", text, re.I)
        or re.search(r"(?:\$\(|&&|\|\||>>?|<<?|\b(?:SELECT|INSERT|UPDATE|DELETE|ALTER|DROP|CREATE)\b\s+.+\b(?:FROM|INTO|TABLE|DATABASE)\b)", text, re.I | re.S)
    )
