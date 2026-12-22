"""Tier 2 self-model scaffolding.

Stores tenant-scoped agent self-model notes as Tier 2 memories.
Phase 3A provides storage/read helpers only; no autonomous self-modification.
"""

from typing import Any

from .memory import recall_memory, save_memory


SELF_MODEL_KEY = "self_model:v1"


def get_self_model(tenant_id: str) -> dict[str, Any]:
    items = recall_memory(tenant_id, SELF_MODEL_KEY, tier=2, limit=1)
    if not items:
        return {"version": 1, "notes": [], "capabilities": ["memory", "playbook_lookup", "tool_rag"]}
    item = items[0]
    return {
        "version": 1,
        "memory_id": item.get("id"),
        "content": item.get("content", ""),
        "metadata": item.get("metadata", {}),
    }


def record_self_model_note(tenant_id: str, note: str, *, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    meta = {"kind": "self_model_note", **(metadata or {})}
    return save_memory(
        tenant_id,
        note[:4000],
        tier=2,
        memory_key=SELF_MODEL_KEY,
        metadata=meta,
    )
