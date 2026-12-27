from __future__ import annotations

import json
import sys
from typing import Any

from .config import load_config
from .security import evaluate_action_request, sanitize_untrusted_text
from .tools import build_default_registry


def _plain(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False)


def handle(payload: dict[str, Any]) -> dict[str, Any]:
    config = load_config()
    action = str(payload.get("action") or "").strip().lower()
    args = payload.get("args") if isinstance(payload.get("args"), dict) else {}
    confirmed = bool(payload.get("confirmed_destructive") is False and False)  # never trust ambiguous
    confirmed = payload.get("confirmed_destructive") is True
    editor_approved = payload.get("editor_approved") is True
    human_override = payload.get("human_override") is True
    sender_id = str(payload.get("sender_id") or "").strip()
    allowed_senders = {str(x).strip() for x in (config.allowed_sender_ids or set()) if str(x).strip()}
    if allowed_senders and sender_id not in allowed_senders:
        return {"ok": False, "status": "blocked", "error": "sender_not_allowlisted", "message": "Sender is not allowlisted for execution."}

    registry = build_default_registry(config)
    if not action:
        return {"ok": False, "status": "blocked", "error": "missing_action", "message": "Missing action."}
    if not registry.is_allowed(action):
        return {"ok": False, "status": "blocked", "error": "action_not_allowlisted", "message": f"Action not allowlisted: {action}"}

    # determine destructive from registry spec
    spec = None
    tool = registry.get(action)
    if tool is not None:
        spec = getattr(tool, "spec", None)
    destructive = bool(getattr(spec, "destructive", False)) or bool(payload.get("destructive"))

    decision = evaluate_action_request(
        action=action,
        args=args,
        destructive=destructive,
        allow_destructive=bool(config.allow_destructive),
        confirmed_destructive=confirmed,
        editor_approved=editor_approved,
        human_override=human_override,
        allowlisted=registry.is_allowed(action),
        source="bridge",
    )
    if decision.action != "allow":
        return {
            "ok": False,
            "status": "blocked" if decision.action == "block" else "approval_required",
            "error": decision.reason,
            "decision": decision.__dict__,
            "message": "Execution blocked by security gate." if decision.action == "block" else "Approval/confirmation required before execution.",
        }

    result = registry.run(action, args, confirmed=confirmed)
    return {
        "ok": bool(result.ok),
        "status": "executed" if result.ok else "error",
        "error": result.error or None,
        "decision": decision.__dict__,
        "output": result.output,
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
