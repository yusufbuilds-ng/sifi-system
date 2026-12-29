from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import FrozenSet


def _env(name: str, default: str = "") -> str:
    return (os.getenv(name) or default).strip()


def _env_int(name: str, default: int, *, minimum: int = 0, maximum: int = 10**9) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _env_float(name: str, default: float, *, minimum: float = 0.0, maximum: float = 10**9) -> float:
    raw = _env(name)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _env_csv(name: str, default: str = "") -> tuple[str, ...]:
    raw = _env(name, default)
    if not raw:
        return ()
    items = []
    for part in raw.split(","):
        item = part.strip().lower()
        if item and item not in items:
            items.append(item)
    return tuple(items)


@dataclass(frozen=True)
class ProviderConfig:
    name: str
    base_url: str
    api_key: str
    model: str
    timeout_seconds: int = 30
    kind: str = "openai_compatible"  # openai_compatible | ollama


@dataclass(frozen=True)
class Budgets:
    max_input_tokens: int = _env_int("SIFI_MAX_INPUT_TOKENS", 4000, minimum=256, maximum=32768)
    max_output_tokens: int = _env_int("SIFI_MAX_OUTPUT_TOKENS", 700, minimum=64, maximum=8192)
    max_context_chars: int = _env_int("SIFI_MAX_CONTEXT_CHARS", 12000, minimum=1000, maximum=120000)
    groq_rpm_limit: int = _env_int("SIFI_GROQ_RPM_LIMIT", 20, minimum=1, maximum=1000)
    groq_tpm_limit: int = _env_int("SIFI_GROQ_TPM_LIMIT", 6000, minimum=256, maximum=1000000)
    cache_ttl_seconds: int = _env_int("SIFI_CACHE_TTL_SECONDS", 300, minimum=10, maximum=86400)
    rag_ttl_seconds: int = _env_int("SIFI_RAG_TTL_SECONDS", 900, minimum=30, maximum=86400)
    max_tool_steps: int = _env_int("SIFI_MAX_TOOL_STEPS", 4, minimum=1, maximum=12)
    request_timeout_seconds: int = _env_int("SIFI_REQUEST_TIMEOUT_SECONDS", 30, minimum=3, maximum=120)


@dataclass(frozen=True)
class Config:
    brain_db_path: str = _env("SIFI_BRAIN_DB", "brain.db")
    host_base_url: str = _env("SIFI_HOST_BASE_URL", "").rstrip("/")
    host_token: str = _env("SIFI_HOST_TOKEN", "")
    host_client_id: str = _env("SIFI_HOST_CLIENT_ID", "sifi-v5")
    allow_destructive: bool = _env("SIFI_ALLOW_DESTRUCTIVE", "false").lower() == "true"
    allowed_tool_names: FrozenSet[str] = field(
        default_factory=lambda: frozenset(_env_csv("SIFI_ALLOWED_TOOLS", "host.status,host.probe,host.services,docker.ps,net.ping,db.health"))
    )
    allowed_host_actions: FrozenSet[str] = field(
        default_factory=lambda: frozenset(_env_csv("SIFI_ALLOWED_HOST_ACTIONS", "status,probe,services,logs"))
    )
    allowed_db_targets: FrozenSet[str] = field(
        default_factory=lambda: frozenset(_env_csv("SIFI_ALLOWED_DB_TARGETS", "app,replica"))
    )
    allowed_sender_ids: FrozenSet[str] = field(
        default_factory=lambda: frozenset(_env_csv("SIFI_ALLOWED_SENDER_IDS", ""))
    )
    webhook_secret: str = _env("SIFI_WEBHOOK_SECRET", "")
    webchat_token: str = _env("SIFI_WEBCHAT_TOKEN", "")
    webchat_allowed_origins: tuple[str, ...] = field(default_factory=lambda: tuple(_env_csv("SIFI_WEBCHAT_ALLOWED_ORIGINS", "")))
    webchat_host: str = _env("SIFI_WEBCHAT_HOST", "127.0.0.1")
    webchat_port: int = _env_int("SIFI_WEBCHAT_PORT", 8080, minimum=1, maximum=65535)
    budgets: Budgets = field(default_factory=Budgets)

    def providers(self) -> list[ProviderConfig]:
        providers: list[ProviderConfig] = []
        ollama_url = _env("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
        ollama_model = _env("OLLAMA_MODEL", "")
        if ollama_model:
            providers.append(
                ProviderConfig(
                    name="ollama",
                    base_url=ollama_url.rstrip("/"),
                    api_key="",
                    model=ollama_model,
                    timeout_seconds=self.budgets.request_timeout_seconds,
                    kind="ollama",
                )
            )
        secondary_key = _env("SIFI_LLM_API_KEY", "")
        secondary_url = _env("SIFI_LLM_BASE_URL", "")
        secondary_model = _env("SIFI_LLM_MODEL", "")
        if secondary_key and secondary_url and secondary_model:
            providers.append(
                ProviderConfig(
                    name="secondary",
                    base_url=secondary_url.rstrip("/"),
                    api_key=secondary_key,
                    model=secondary_model,
                    timeout_seconds=self.budgets.request_timeout_seconds,
                    kind="openai_compatible",
                )
            )
        groq_key = _env("GROQ_API_KEY", "")
        groq_model = _env("GROQ_MODEL", "openai/gpt-oss-120b")
        groq_url = _env("GROQ_BASE_URL", "https://api.groq.com/openai/v1")
        if groq_key:
            providers.append(
                ProviderConfig(
                    name="groq",
                    base_url=groq_url.rstrip("/"),
                    api_key=groq_key,
                    model=groq_model,
                    timeout_seconds=self.budgets.request_timeout_seconds,
                    kind="openai_compatible",
                )
            )
        return providers

    def require(self, name: str, value: str) -> str:
        if value:
            return value
        raise RuntimeError(f"Missing required config: {name}")


def load_config() -> Config:
    return Config()
