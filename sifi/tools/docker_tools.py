from __future__ import annotations

import json
import subprocess
from typing import Any

from .base import ToolResult, ToolSpec, err, ok


class DockerPsTool:
    spec = ToolSpec(
        name="docker.ps",
        description="List local docker containers (read-only).",
        schema={"type": "object", "properties": {"all": {"type": "boolean"}}},
        destructive=False,
    )

    def run(self, args: dict[str, Any], *, confirmed: bool = False) -> ToolResult:
        show_all = bool(args.get("all", False))
        cmd = ["docker", "ps", "--format", "{{json .}}"]
        if show_all:
            cmd.insert(2, "-a")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        except Exception as e:
            return err(self.spec.name, "docker_exec_failed", str(e)[:300])
        if proc.returncode != 0:
            return err(self.spec.name, "docker_ps_failed", (proc.stderr or proc.stdout).strip()[:300])
        rows = []
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                rows.append({"raw": line[:500]})
        return ok(self.spec.name, {"count": len(rows), "containers": rows[:100]})
