from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from .db import tenant_conn
from .guardrails import prune_tool_output, redact_secrets, require_tenant_id


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    keywords: tuple[str, ...]
    permission: str
    builtin: bool = True


TOOLS: dict[str, ToolSpec] = {
    "save_memory": ToolSpec(
        "save_memory",
        "Persist a durable tenant-scoped fact or preference.",
        ("remember", "save", "memory", "note", "preference"),
        "memory:write",
    ),
    "recall_memory": ToolSpec(
        "recall_memory",
        "Recall tenant-scoped memories from Tier 0.",
        ("recall", "remember", "memory", "what did", "previous"),
        "memory:read",
    ),
    "update_profile": ToolSpec(
        "update_profile",
        "Update the tenant-scoped user profile.",
        ("profile", "preference", "about me", "set my"),
        "profile:write",
    ),
    "select_playbook": ToolSpec(
        "select_playbook",
        "Select a tenant playbook that matches the request.",
        ("playbook", "workflow", "procedure", "steps"),
        "playbook:read",
    ),
}


def load_tenant_registry(tenant_id: str) -> dict[str, ToolSpec]:
    tid = require_tenant_id(tenant_id)
    registry = dict(TOOLS)
    with tenant_conn(tid) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT plugin_name, version, permissions
                FROM public.plugin_versions
                WHERE tenant_id = %s::uuid AND is_enabled = true
                ORDER BY plugin_name, version DESC
                """,
                (tid,),
            )
            rows = cur.fetchall()
    for plugin_name, _version, permissions in rows:
        perms = permissions if isinstance(permissions, dict) else {}
        declared = perms.get("tools") if isinstance(perms.get("tools"), list) else []
        for raw in declared:
            name = str(raw).strip()[:64]
            if not name or name in registry:
                continue
            registry[name] = ToolSpec(
                name=name,
                description=f"Plugin tool provided by {str(plugin_name)[:64]}.",
                keywords=(name.replace("_", " "), str(plugin_name)[:64]),
                permission=f"plugin:{name}",
                builtin=False,
            )
    return registry


def tool_permissions(tenant_id: str) -> set[str]:
    tid = require_tenant_id(tenant_id)
    with tenant_conn(tid) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT permissions FROM public.plugin_versions
                WHERE tenant_id = %s::uuid AND is_enabled = true
                """,
                (tid,),
            )
            rows = cur.fetchall()
    allowed: set[str] = set()
    for row in rows:
        perms = row[0] if isinstance(row[0], dict) else {}
        raw = perms.get("permissions")
        if isinstance(raw, list):
            allowed.update(str(item).strip() for item in raw if str(item).strip())
        if isinstance(raw, dict):
            for key, enabled in raw.items():
                if enabled is True or enabled == "allow":
                    allowed.add(str(key).strip())
        for grant in ("permissions", "grants", "scopes"):
            vals = perms.get(grant)
            if isinstance(vals, list):
                allowed.update(str(item).strip() for item in vals if str(item).strip())
    return allowed


def is_tool_allowed(spec: ToolSpec, allowed: set[str]) -> bool:
    return spec.builtin or spec.permission in allowed or f"tool:{spec.name}" in allowed


def select_tools(text: str, registry: dict[str, ToolSpec], *, allowed: set[str], limit: int = 3) -> list[ToolSpec]:
    haystack = (text or "").lower()
    words = {w for w in haystack.replace("_", " ").split() if len(w) > 2}
    scored: list[tuple[int, ToolSpec]] = []
    for spec in registry.values():
        if not is_tool_allowed(spec, allowed):
            continue
        score = sum(1 for kw in spec.keywords if kw in haystack)
        score += sum(1 for word in words if word in spec.description.lower())
        if score > 0:
            scored.append((score, spec))
    scored.sort(key=lambda item: (-item[0], item[1].name))
    return [spec for _score, spec in scored[: max(0, min(int(limit), 5))]]


def record_tool_run(
    tenant_id: str,
    tool_name: str,
    payload: dict[str, Any],
    *,
    status: str,
    started: float,
    output: dict[str, Any] | None = None,
    job_id: str = "",
    channel_type: str = "",
    user_id: str | None = None,
) -> str | None:
    tid = require_tenant_id(tenant_id)
    if status not in ("pending", "success", "failed", "blocked"):
        raise ValueError("invalid tool run status")
    safe_payload = prune_tool_output(payload)
    safe_output = prune_tool_output(output or {})
    if job_id:
        safe_payload = {"job_id": str(job_id)[:128], "channel_type": str(channel_type)[:32], "input": safe_payload}
    with tenant_conn(tid) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO public.tool_runs (tenant_id, tool_name, input_payload, output_payload, status, latency_ms)
                VALUES (%s::uuid, %s, %s::jsonb, %s::jsonb, %s, %s)
                RETURNING id
                """,
                (
                    tid,
                    redact_secrets(str(tool_name))[:128],
                    json.dumps(safe_payload, default=str)[:4000],
                    json.dumps(safe_output, default=str)[:4000],
                    status,
                    max(0, int((time.monotonic() - started) * 1000)),
                ),
            )
            run_id = cur.fetchone()[0]
            cur.execute("INSERT INTO public.security_events(tenant_id,user_id,event,outcome) VALUES(%s,%s,'tool',%s)",
                        (tid, user_id, {"success":200,"blocked":403,"failed":500}.get(status,202)))
    return str(run_id)


class LoopBreaker:
    def __init__(self, max_steps: int = 4, max_seconds: float = 20.0) -> None:
        self.max_steps = max(1, min(int(max_steps), 12))
        self.max_seconds = max(1.0, float(max_seconds))
        self.started = time.monotonic()
        self.steps = 0
        self.repeated = 0
        self._last: tuple[str, str] | None = None
        self.reason = ""

    def allow(self, tool_name: str, arguments: str) -> bool:
        if self.steps >= self.max_steps:
            self.reason = "max_steps"
            return False
        if time.monotonic() - self.started >= self.max_seconds:
            self.reason = "timeout"
            return False
        signature = (str(tool_name), str(arguments))
        if signature == self._last:
            self.repeated += 1
            if self.repeated >= 2:
                self.reason = "repeated_call"
                return False
        else:
            self.repeated = 0
        self._last = signature
        self.steps += 1
        return True


def consume_approval(tenant_id, user_id, approval_id, name, args):
    from .db import valid_uuid
    if name not in ("recall_memory", "select_playbook") or not valid_uuid(user_id) or not valid_uuid(approval_id):
        return False
    with tenant_conn(tenant_id) as conn, conn.cursor() as cur:
        cur.execute("SELECT public.consume_beta_approval(%s,%s,%s,%s,%s::jsonb)",
                    (approval_id, tenant_id, user_id, name, json.dumps(args)))
        return cur.fetchone()[0] is True
