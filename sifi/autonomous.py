from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .config import load_config
from .ragis import RAGIS
from .router import DeterministicRouter
from .storage import BrainStore
from .thinking import ThinkingEngine
from .tools import build_default_registry


@dataclass
class RunReport:
    goal: str
    status: str
    plan: dict[str, Any]
    observations: list[dict[str, Any]] = field(default_factory=list)
    verification: dict[str, Any] = field(default_factory=dict)


class AutonomousRunner:
    """Bounded autonomous runner with typed tools and structured plan/verify passes."""

    def __init__(self) -> None:
        self.config = load_config()
        self.store = BrainStore(self.config.brain_db_path)
        self.router = DeterministicRouter()
        self.ragis = RAGIS(self.store, max_chars=self.config.budgets.max_context_chars)
        self.thinking = ThinkingEngine(self.config, self.store, self.router, self.ragis)
        self.tools = build_default_registry(self.config)

    def close(self) -> None:
        self.store.close()

    def run(self, goal: str, *, confirmed_destructive: bool = False, editor_approved: bool = False, human_override: bool = False) -> RunReport:
        context = self.ragis.ground_prompt(goal, max_chars=min(self.config.budgets.max_context_chars, 6000))
        plan = self.thinking.plan_json(goal, context=context)
        observations: list[dict[str, Any]] = []

        for step in plan.get("steps", [])[: self.config.budgets.max_tool_steps]:
            tool_name = str(step.get("tool") or "")
            args = step.get("args") if isinstance(step.get("args"), dict) else {}
            destructive = bool(step.get("destructive"))
            # Hard gate: destructive steps never execute without explicit confirmation AND config allowance.
            override = editor_approved is True and human_override is True
            if destructive and not (self.config.allow_destructive is True and confirmed_destructive is True and override):
                obs = {
                    "step_id": step.get("id"),
                    "tool": tool_name,
                    "ok": False,
                    "error": "confirmation_required",
                    "status": "approval_required",
                    "decision": {"details": {"override": override}},
                    "output": {"escalation": {"human_override_supported": True}, "message": "Destructive step blocked. Explicit confirmation required."},
                }
                observations.append(obs)
                self.store.record_tool_run(tool_name or "unknown", {"args": args, "goal": goal, "confirmed_destructive": bool(confirmed_destructive)}, obs, False)
                break

            result = self.tools.run(tool_name, args, confirmed=(confirmed_destructive is True))
            obs = {
                "step_id": step.get("id"),
                "tool": tool_name,
                "ok": result.ok,
                "status": "executed" if result.ok else "failed",
                "error": result.error,
                "output": result.output,
            }
            observations.append(obs)
            self.store.record_tool_run(tool_name or "unknown", {"args": args, "goal": goal, "confirmed_destructive": bool(confirmed_destructive)}, obs, result.ok)
            # Index structured observation for future RAG grounding.
            self.store.put_memory(
                kind="incident" if not result.ok else "tool_output",
                key=tool_name,
                content=json.dumps(obs, ensure_ascii=False)[:8000],
                meta={"goal": goal[:200], "step_id": step.get("id")},
                ttl_seconds=self.config.budgets.rag_ttl_seconds,
            )
            if not result.ok:
                break

        verification = self.thinking.verify_json(goal, plan, observations)
        report = RunReport(goal=goal, status=str(verification.get("status") or "blocked"), plan=plan, observations=observations, verification=verification)
        self.store.put_memory(
            kind="conversation",
            key="autonomous_report",
            content=json.dumps({"goal": goal, "status": report.status, "verification": verification}, ensure_ascii=False),
            meta={"route": "autonomous"},
            ttl_seconds=7 * 24 * 3600,
        )
        return report


def run_goal(goal: str, *, confirmed_destructive: bool = False) -> dict[str, Any]:
    runner = AutonomousRunner()
    try:
        report = runner.run(goal, confirmed_destructive=confirmed_destructive)
        return {
            "goal": report.goal,
            "status": report.status,
            "plan": report.plan,
            "observations": report.observations,
            "verification": report.verification,
        }
    finally:
        runner.close()
