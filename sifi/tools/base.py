from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Protocol


class ToolError(RuntimeError):
    def __init__(self, code: str, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    destructive: bool = False
    schema: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolResult:
    ok: bool
    tool: str
    output: dict[str, Any]
    error: str = ""


class ToolHandler(Protocol):
    spec: ToolSpec

    def run(self, args: dict[str, Any], *, confirmed: bool = False) -> ToolResult: ...


def ok(tool: str, output: dict[str, Any]) -> ToolResult:
    return ToolResult(ok=True, tool=tool, output=output)


def err(tool: str, code: str, message: str) -> ToolResult:
    return ToolResult(ok=False, tool=tool, output={"code": code}, error=message)
