import json
from typing import Any

from .db import tenant_conn


def select_playbook(tenant_id: str, user_text: str, limit: int = 1) -> list[dict[str, Any]]:
    q = (user_text or "").strip().lower()
    with tenant_conn(tenant_id) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, name, description, steps
                FROM public.playbooks
                WHERE tenant_id = %s::uuid AND is_active = true
                ORDER BY updated_at DESC
                LIMIT 50
                """,
                (tenant_id,),
            )
            rows = cur.fetchall()
    scored: list[tuple[int, dict[str, Any]]] = []
    for row in rows:
        name = str(row[1] or "")
        desc = str(row[2] or "")
        blob = f"{name} {desc}".lower()
        score = sum(1 for word in q.split() if len(word) > 2 and word in blob)
        if not q:
            score = 1
        if score <= 0:
            continue
        scored.append(
            (
                score,
                {
                    "id": str(row[0]),
                    "name": name,
                    "description": desc,
                    "steps": row[3] or [],
                },
            )
        )
    scored.sort(key=lambda item: (-item[0], item[1]["name"]))
    return [item[1] for item in scored[: max(1, min(int(limit), 5))]]


def record_playbook_run(tenant_id: str, playbook: dict[str, Any], *, status: str = "success") -> None:
    # Playbook execution is recorded via tool_runs by the agent; keep this as a
    # lightweight hook for future Tier-1 playbook outcome tracking.
    _ = (tenant_id, playbook, status)
    return None
