from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .config import ProviderConfig


class ProviderError(RuntimeError):
    def __init__(self, code: str, message: str, *, retryable: bool = False, status: int | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable
        self.status = status


@dataclass(frozen=True)
class ModelResult:
    provider: str
    model: str
    text: str
    raw: dict[str, Any]
    prompt_tokens: int = 0
    completion_tokens: int = 0


def _post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: int) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        retryable = e.code in {408, 409, 429, 500, 502, 503, 504}
        raise ProviderError(f"http_{e.code}", body[:300] or str(e), retryable=retryable, status=e.code) from e
    except urllib.error.URLError as e:
        raise ProviderError("network_error", str(e.reason)[:300], retryable=True) from e
    try:
        return json.loads(body) if body else {}
    except Exception as e:
        raise ProviderError("invalid_json", body[:300], retryable=False) from e


class RawHTTPProvider:
    """Minimal raw HTTP provider client (no heavy SDK wrappers)."""

    def __init__(self, config: ProviderConfig):
        self.config = config

    def generate(self, *, system: str, user: str, max_tokens: int, temperature: float = 0.2) -> ModelResult:
        if self.config.kind == "ollama":
            return self._generate_ollama(system=system, user=user, max_tokens=max_tokens, temperature=temperature)
        return self._generate_openai_compatible(system=system, user=user, max_tokens=max_tokens, temperature=temperature)

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        return headers

    def _generate_openai_compatible(self, *, system: str, user: str, max_tokens: int, temperature: float) -> ModelResult:
        payload = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }
        data = _post_json(f"{self.config.base_url}/chat/completions", payload, self._headers(), self.config.timeout_seconds)
        choices = data.get("choices") or []
        msg = (choices[0] or {}).get("message") if choices else {}
        content = ""
        if isinstance(msg, dict):
            raw = msg.get("content")
            if isinstance(raw, str):
                content = raw
            elif isinstance(raw, list):
                # tolerate structured content blocks
                parts = []
                for item in raw:
                    if isinstance(item, dict) and isinstance(item.get("text"), str):
                        parts.append(item["text"])
                content = "".join(parts)
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        return ModelResult(
            provider=self.config.name,
            model=self.config.model,
            text=content.strip(),
            raw=data if isinstance(data, dict) else {},
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
        )

    def _generate_ollama(self, *, system: str, user: str, max_tokens: int, temperature: float) -> ModelResult:
        payload = {
            "model": self.config.model,
            "stream": False,
            "options": {"temperature": temperature, "num_predict": max_tokens},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        data = _post_json(f"{self.config.base_url}/api/chat", payload, {}, self.config.timeout_seconds)
        message = data.get("message") if isinstance(data.get("message"), dict) else {}
        text = str(message.get("content") or "").strip()
        # Ollama returns eval/prompt counts; normalize best-effort.
        pt = int(data.get("prompt_eval_count") or 0)
        ct = int(data.get("eval_count") or 0)
        return ModelResult(provider=self.config.name, model=self.config.model, text=text, raw=data if isinstance(data, dict) else {}, prompt_tokens=pt, completion_tokens=ct)
