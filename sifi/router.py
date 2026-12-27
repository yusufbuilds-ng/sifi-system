from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable


PLAIN_TEXT_RULE = "Return plain text only. No markdown, no bold, no backticks, no headers."


@dataclass(frozen=True)
class RouteDecision:
    kind: str  # fast | plan
    name: str
    reason: str
    plain_text: bool = True


@dataclass(frozen=True)
class FastRoute:
    name: str
    pattern: re.Pattern[str]
    handler: Callable[[str], str]


def _clean(text: str) -> str:
    return " ".join((text or "").strip().split())


def _normalize(text: str) -> str:
    return _clean(text).lower()


def _plain(text: str) -> str:
    # Deterministic sanitizer for fast-path output.
    t = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    t = t.replace("\\n", "\n")
    t = re.sub(r"```.*?```", lambda m: m.group(0).replace("```", ""), t, flags=re.S)
    t = t.replace("`", "")
    t = re.sub(r"(?m)^\s{0,3}#{1,6}\s*", "", t)
    t = re.sub(r"\*\*(.+?)\*\*", r"\1", t)
    t = re.sub(r"__(.+?)__", r"\1", t)
    t = re.sub(r"(?m)^\s*[-*+]\s+", "- ", t)
    t = re.sub(r"\n{3,}", "\n\n", t)
    return t.strip()


class DeterministicRouter:
    """Fast-path router: exact/prefix/keyword triggers bypass models completely."""

    def __init__(self) -> None:
        self._exact: dict[str, str] = {
            "ping": "pong",
            "status": "Sifi is online. Ask for host status, service status, or a specific check.",
            "help": "I can help with host status, service checks, logs review, docker status, network checks, and safe runbook steps. Ask a direct question.",
            "who are you": "I am Sifi, a read-only server operations assistant.",
        }
        self._routes: list[FastRoute] = [
            FastRoute("greeting", re.compile(r"^(hi|hello|hey|yo|good (morning|afternoon|evening))\b"), lambda _m: "Hello. What do you need help with?"),
            FastRoute("thanks", re.compile(r"^(thanks|thank you|thx)\b"), lambda _m: "You're welcome."),
            FastRoute("identity", re.compile(r"\b(who are you|what are you|what can you do)\b"), lambda _m: self._exact["who are you"]),
            FastRoute("host_status", re.compile(r"\b(host|server)\s+(status|health)\b|\bstatus of (host|server)\b"), lambda _m: "Use the host status command to fetch live status. I can summarize the result in plain text."),
            FastRoute("disk", re.compile(r"\b(disk|storage)\s+(usage|space|full)\b"), lambda _m: "Ask for a disk usage check on the target host. I can report used space, free space, and top consumers."),
            FastRoute("memory", re.compile(r"\b(memory|ram)\s+(usage|pressure|leak)\b"), lambda _m: "Ask for a memory check on the target host. I can report used, free, and top processes."),
            FastRoute("cpu", re.compile(r"\b(cpu|load)\s+(usage|high|spike)\b"), lambda _m: "Ask for CPU/load check on the target host. I can report load averages and top processes."),
            FastRoute("logs", re.compile(r"\b(logs?|journalctl|tail logs?)\b"), lambda _m: "Specify the service name and time window. I can fetch and summarize the relevant log lines."),
            FastRoute("docker", re.compile(r"\b(docker|container|containers)\s+(status|ps|running|down)\b"), lambda _m: "Ask for docker status on the target host. I can list container state and recent restarts."),
            FastRoute("network", re.compile(r"\b(ping|dns|network|connectivity|port)\b"), lambda _m: "Specify the host or port to check. I can run a safe connectivity check and report the result."),
        ]

    def decide(self, message: str) -> RouteDecision:
        norm = _normalize(message)
        if not norm:
            return RouteDecision(kind="fast", name="empty", reason="empty_message")
        if norm in self._exact:
            return RouteDecision(kind="fast", name="exact", reason=f"exact:{norm}")
        for route in self._routes:
            if route.pattern.search(norm):
                return RouteDecision(kind="fast", name=route.name, reason=f"pattern:{route.name}")
        # obvious direct lookup-like prompts that still should not burn model tokens
        if len(norm.split()) <= 4 and any(norm.startswith(p) for p in ("uptime", "hostname", "ip", "version")):
            return RouteDecision(kind="fast", name="short_lookup", reason="short_lookup")
        return RouteDecision(kind="plan", name="llm", reason="no_fast_match", plain_text=False)

    def respond(self, message: str) -> str | None:
        norm = _normalize(message)
        if not norm:
            return "Please enter a question."
        if norm in self._exact:
            return _plain(self._exact[norm])
        for route in self._routes:
            if route.pattern.search(norm):
                return _plain(route.handler(message))
        if len(norm.split()) <= 4 and any(norm.startswith(p) for p in ("uptime", "hostname", "ip", "version")):
            return _plain("Ask for that specific host fact and I will fetch it from verified host data.")
        return None

    def ensure_plain_text(self, text: str) -> str:
        return _plain(text)
