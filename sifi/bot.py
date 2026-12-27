from __future__ import annotations

import json
import sys
from dataclasses import asdict

from .config import load_config
from .ragis import RAGIS
from .router import DeterministicRouter
from .storage import BrainStore
from .thinking import ThinkingEngine


class SifiBot:
    """Thin transport adapter. No provider/business logic duplication; delegates to v5 modules."""

    def __init__(self) -> None:
        self.config = load_config()
        self.store = BrainStore(self.config.brain_db_path)
        self.router = DeterministicRouter()
        self.ragis = RAGIS(self.store, max_chars=self.config.budgets.max_context_chars)
        self.thinking = ThinkingEngine(self.config, self.store, self.router, self.ragis)

    def handle_message(self, text: str) -> dict:
        result = self.thinking.answer(text, force_plain_text=True)
        # Store conversation minimally (no secrets; content is user/assistant text only).
        self.store.put_memory(kind="conversation", key="user", content=text[:4000], meta={"role": "user"}, ttl_seconds=7 * 24 * 3600)
        self.store.put_memory(kind="conversation", key="assistant", content=result.answer[:4000], meta={"role": "assistant", "route": result.route, "provider": result.provider}, ttl_seconds=7 * 24 * 3600)
        return asdict(result)

    def close(self) -> None:
        self.store.close()


def main(argv: list[str] | None = None) -> int:
    argv = argv or sys.argv[1:]
    bot = SifiBot()
    try:
        if argv:
            text = " ".join(argv).strip()
            print(bot.handle_message(text)["answer"])
            return 0
        for line in sys.stdin:
            text = line.rstrip("\n")
            if not text.strip():
                continue
            if text.strip().lower() in {"exit", "quit"}:
                break
            resp = bot.handle_message(text)
            # plain text transport by default; JSON available via env/flag in future
            print(resp["answer"])
            sys.stdout.flush()
        return 0
    finally:
        bot.close()


if __name__ == "__main__":
    raise SystemExit(main())
