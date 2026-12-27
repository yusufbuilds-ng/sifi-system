from __future__ import annotations

import socket
import time
from typing import Any

from .base import ToolResult, ToolSpec, err, ok


class NetPingTool:
    spec = ToolSpec(
        name="net.ping",
        description="TCP connect check to host:port (read-only).",
        schema={"type": "object", "properties": {"host": {"type": "string"}, "port": {"type": "integer"}, "timeout_seconds": {"type": "number"}}, "required": ["host", "port"]},
    )

    def run(self, args: dict[str, Any], *, confirmed: bool = False) -> ToolResult:
        host = str(args.get("host") or "").strip()
        port = int(args.get("port") or 0)
        timeout = float(args.get("timeout_seconds") or 3.0)
        if not host or port <= 0 or port > 65535:
            return err(self.spec.name, "invalid_args", "host and valid port are required")
        if any(c.isspace() for c in host) or "/" in host or "\\" in host:
            return err(self.spec.name, "invalid_host", "invalid host")
        start = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                ms = int((time.monotonic() - start) * 1000)
            return ok(self.spec.name, {"host": host, "port": port, "reachable": True, "latency_ms": ms})
        except Exception as e:
            ms = int((time.monotonic() - start) * 1000)
            return ok(self.spec.name, {"host": host, "port": port, "reachable": False, "latency_ms": ms, "error": str(e)[:200]})
