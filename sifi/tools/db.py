from __future__ import annotations

import os
import sqlite3
from typing import Any

from ..config import Config
from .base import ToolResult, ToolSpec, err, ok


class DbHealthTool:
    spec = ToolSpec(
        name="db.health",
        description="Read-only DB health check for allowlisted target names.",
        schema={"type": "object", "properties": {"target": {"type": "string"}}},
    )

    def __init__(self, config: Config):
        self.config = config

    def run(self, args: dict[str, Any], *, confirmed: bool = False) -> ToolResult:
        target = str(args.get("target") or "app").strip().lower()
        if target not in self.config.allowed_db_targets:
            return err(self.spec.name, "db_target_not_allowed", "target not allowlisted")
        # Local-only safe check: if a DSN env is configured for target, only report presence/shape, not secret.
        env_name = f"SIFI_DB_DSN_{target.upper()}"
        dsn = (os.getenv(env_name) or "").strip()
        if not dsn:
            return ok(self.spec.name, {"target": target, "configured": False, "status": "unknown"})
        # Never return DSN. Only report basic scheme and sqlite reachability when sqlite:/// is used.
        scheme = dsn.split(":", 1)[0].lower()
        out: dict[str, Any] = {"target": target, "configured": True, "scheme": scheme}
        if scheme == "sqlite":
            path = dsn[len("sqlite:///"):] if dsn.startswith("sqlite:///") else dsn.split(":", 1)[1]
            try:
                conn = sqlite3.connect(path)
                conn.execute("SELECT 1")
                conn.close()
                out["status"] = "ok"
            except Exception as e:
                out["status"] = "error"
                out["error"] = str(e)[:200]
        else:
            out["status"] = "configured"
        return ok(self.spec.name, out)
