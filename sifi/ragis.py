from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .storage import BrainStore, MemoryRow


def _norm(text: str) -> str:
    return " ".join((text or "").strip().lower().split())


@dataclass(frozen=True)
class RetrievalContext:
    query: str
    items: list[MemoryRow]
    text: str
    truncated: bool


class RAGIS:
    """Retrieval-Augmented Grounded Intelligence Store.

    Hybrid retrieval (FTS5 lexical + deterministic local embedding similarity)
    over verified runbooks and past tool outputs before any model call.
    """

    def __init__(self, store: BrainStore, *, default_limit: int = 6, max_chars: int = 12000):
        self.store = store
        self.default_limit = default_limit
        self.max_chars = max_chars

    def cache_key(self, query: str) -> str:
        return "rag:" + hashlib.sha256(_norm(query).encode("utf-8")).hexdigest()

    def retrieve(self, query: str, *, limit: int | None = None, max_chars: int | None = None) -> RetrievalContext:
        limit = limit or self.default_limit
        max_chars = max_chars or self.max_chars
        items = self.store.search_hybrid(query, limit=limit)
        # Prefer verified/grounded kinds first when scores tie (search_hybrid already boosts).
        lines: list[str] = []
        total = 0
        truncated = False
        for row in items:
            header = f"[{row.kind}] {row.key}".strip()
            body = (row.content or "").strip()
            block = f"{header}\n{body}".strip()
            if not block:
                continue
            if total + len(block) + 2 > max_chars:
                remaining = max_chars - total - 2
                if remaining > 120:
                    lines.append(block[:remaining] + "\n[truncated]")
                truncated = True
                break
            lines.append(block)
            total += len(block) + 2
        return RetrievalContext(query=query, items=items, text="\n\n".join(lines), truncated=truncated)

    def ground_prompt(self, query: str, *, limit: int | None = None, max_chars: int | None = None) -> str:
        ctx = self.retrieve(query, limit=limit, max_chars=max_chars)
        if not ctx.text:
            return "No verified runbook or tool-output context was found for this query."
        return ctx.text
