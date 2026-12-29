from __future__ import annotations

import json
import sys
import os
from uuid import UUID
from .redact import redact_obj
from typing import Any

from .config import load_config
from .security import evaluate_action_request
from .tools import build_default_registry


def _plain(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False)


def handle(payload: dict[str, Any]) -> dict[str, Any]:
    config = load_config()
    denied = {"ok": False, "status": "blocked", "error": "authorization_required"}
    if not isinstance(payload, dict) or payload.get("destructive") is not False:
        return denied
    action, args = payload.get("action"), payload.get("args")
    try:
        tenant, user, approval = (str(UUID(str(payload.get(k)))) for k in ("tenant_id", "user_id", "approval_id"))
    except ValueError:
        return denied
    sender = f"web:{tenant}:{user}"
    if (tenant != os.getenv("SIFI_BRIDGE_TENANT_ID") or approval != os.getenv("SIFI_APPROVAL_ID")
            or sender != payload.get("sender_id") or sender not in config.allowed_sender_ids
            or action not in ("host.status", "host.services", "host.probe")
            or action not in config.allowed_tool_names or args != {}):
        return denied

    registry = build_default_registry(config)
    tool = registry.get(action)
    if tool is None:
        return denied
    decision = evaluate_action_request(action=action, args=args, destructive=tool.spec.destructive,
                                       allowlisted=registry.is_allowed(action), source="bridge")
    if decision.action != "allow":
        return {
            "ok": False,
            "status": "blocked" if decision.action == "block" else "approval_required",
            "error": decision.reason,
            "decision": decision.__dict__,
            "message": "Execution blocked by security gate." if decision.action == "block" else "Approval/confirmation required before execution.",
        }

    result = tool.run(args, confirmed=False)
    return {
        "ok": bool(result.ok),
        "status": "executed" if result.ok else "error",
        "error": result.error or None,
        "decision": decision.__dict__,
        "output": redact_obj(result.output),
        "message": "Action executed." if result.ok else "Action failed.",
    }


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        print(_plain({"ok": False, "status": "blocked", "error": "invalid_json"}))
        return 0
    if not isinstance(payload, dict):
        payload = {}
    print(_plain(handle(payload)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
