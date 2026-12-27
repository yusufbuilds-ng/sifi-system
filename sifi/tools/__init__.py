from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..config import Config
from .base import ToolHandler, ToolResult, err
from .db import DbHealthTool
from .docker_tools import DockerPsTool
from .host import HostClient, HostProbeTool, HostServicesTool, HostStatusTool
from .net import NetPingTool


class DestructiveGuardTool:
    """Wraps a tool and enforces explicit confirmation for destructive operations."""

    def __init__(self, inner: ToolHandler):
        self.inner = inner
        self.spec = inner.spec

    def run(self, args: dict[str, Any], *, confirmed: bool = False) -> ToolResult:
        if self.spec.destructive and not confirmed:
            return err(self.spec.name, "confirmation_required", "Destructive action requires explicit confirmation.")
        return self.inner.run(args, confirmed=confirmed)


@dataclass
class ToolRegistry:
    tools: dict[str, ToolHandler]

    def get(self, name: str) -> ToolHandler | None:
        return self.tools.get(name)

    def list_specs(self) -> list[dict[str, Any]]:
        return [
            {
                "name": t.spec.name,
                "description": t.spec.description,
                "destructive": t.spec.destructive,
                "schema": t.spec.schema,
            }
            for t in self.tools.values()
        ]

    def run(self, name: str, args: dict[str, Any] | None = None, *, confirmed: bool = False) -> ToolResult:
        tool = self.get(name)
        if tool is None:
            return err(name, "tool_not_allowed", "Tool is not allowlisted.")
        safe_args = args if isinstance(args, dict) else {}
        return tool.run(safe_args, confirmed=confirmed)


def build_default_registry(config: Config) -> ToolRegistry:
    host_client = HostClient(config)
    candidates: list[ToolHandler] = [
        HostStatusTool(host_client),
        HostProbeTool(host_client),
        HostServicesTool(host_client),
        DockerPsTool(),
        NetPingTool(),
        DbHealthTool(config),
    ]
    allowed = set(config.allowed_tool_names)
    tools: dict[str, ToolHandler] = {}
    for tool in candidates:
        if tool.spec.name not in allowed:
            continue
        tools[tool.spec.name] = DestructiveGuardTool(tool)
    return ToolRegistry(tools=tools)
