from __future__ import annotations

import json
import re
from typing import Any

SENSITIVE_KEY_RE = re.compile(r"(token|secret|password|api[_-]?key|authorization|cookie|session|credential|private|bearer)", re.I)
TOKEN_RE = re.compile(r"\b(sifi_(?:tok|host|enroll)_[A-Za-z0-9_-]{8,})\b")
BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._\-]+", re.I)
ASSIGN_RE = re.compile(r"(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|KEY)[A-Z0-9_]*)\s*=\s*([^\s,;]+)")


def redact_text(value: str, *, limit: int = 4000) -> str:
    text = str(value or "")
    text = re.sub(r"(?:gsk_|sk-)[A-Za-z0-9_-]{8,}", "[REDACTED]", text)
    text = BEARER_RE.sub("Bearer [REDACTED]", text)
    text = TOKEN_RE.sub("[REDACTED_TOKEN]", text)
    text = ASSIGN_RE.sub(r"\1=[REDACTED]", text)
    if len(text) > limit:
        return text[:limit] + "...[truncated]"
    return text


def redact_obj(value: Any, *, depth: int = 0, limit: int = 4000) -> Any:
    if depth > 6:
        return "[truncated]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in list(value.items())[:100]:
            key = str(k)
            if SENSITIVE_KEY_RE.search(key):
                out[key] = "[REDACTED]"
            else:
                out[key] = redact_obj(v, depth=depth + 1, limit=limit)
        return out
    if isinstance(value, list):
        return [redact_obj(v, depth=depth + 1, limit=limit) for v in value[:100]]
    if isinstance(value, str):
        return redact_text(value, limit=limit)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(repr(value), limit=limit)


def safe_json(value: Any, *, limit: int = 8000) -> str:
    try:
        raw = json.dumps(redact_obj(value), ensure_ascii=False, default=str)
    except Exception:
        raw = redact_text(repr(value), limit=limit)
    return raw[:limit]


def chat_text(value: str) -> str:
    if re.search(r"[{}]|</?(?:tool_call|function_call)>", value, re.I):
        return "Tool data hidden. No execution confirmed."
    return redact_text(value)
