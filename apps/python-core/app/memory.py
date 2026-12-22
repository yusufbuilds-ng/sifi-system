import json
from typing import Any

from .db import tenant_conn, valid_uuid


def save_memory(
    tenant_id: str,
    content: str,
    *,
    tier: int = 0,
    memory_key: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if tier not in (0, 1, 2):
        raise ValueError("tier must be 0, 1, or 2")
    content = (content or "").strip()
    if not content:
        raise ValueError("content is required")
    meta = json.dumps(metadata or {})
    with tenant_conn(tenant_id) as conn:
        with conn.cursor() as cur:
            if memory_key:
                cur.execute(
                    """
                    SELECT id FROM public.memories
                    WHERE tenant_id = %s::uuid AND tier = %s AND memory_key = %s
                    ORDER BY updated_at DESC LIMIT 1
                    """,
                    (tenant_id, tier, memory_key),
                )
                row = cur.fetchone()
                if row:
                    cur.execute(
                        """
                        UPDATE public.memories
                        SET content = %s, metadata = %s::jsonb, updated_at = now()
                        WHERE id = %s::uuid
                        RETURNING id
                        """,
                        (content[:4000], meta, str(row[0])),
                    )
                    mem_id = cur.fetchone()[0]
                    return {"id": str(mem_id), "memory_key": memory_key, "tier": tier, "updated": True}
            cur.execute(
                """
                INSERT INTO public.memories (tenant_id, tier, memory_key, content, metadata)
                VALUES (%s::uuid, %s, %s, %s, %s::jsonb)
                RETURNING id
                """,
                (tenant_id, tier, memory_key, content[:4000], meta),
            )
            mem_id = cur.fetchone()[0]
    return {"id": str(mem_id), "memory_key": memory_key, "tier": tier, "updated": False}


def recall_memory(
    tenant_id: str,
    query: str = "",
    *,
    tier: int | None = 0,
    limit: int = 5,
) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 20))
    q = (query or "").strip()
    params: list[Any] = [tenant_id]
    where = ["tenant_id = %s::uuid"]
    if tier is not None:
        if tier not in (0, 1, 2):
            raise ValueError("tier must be 0, 1, or 2")
        where.append("tier = %s")
        params.append(tier)
    if q:
        where.append("(content ILIKE %s OR COALESCE(memory_key,'') ILIKE %s)")
        like = f"%{q[:200]}%"
        params.extend([like, like])
    params.append(limit)
    sql = f"""
        SELECT id, tier, memory_key, content, metadata, updated_at
        FROM public.memories
        WHERE {' AND '.join(where)}
        ORDER BY updated_at DESC
        LIMIT %s
    """
    with tenant_conn(tenant_id) as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
    return [
        {
            "id": str(r[0]),
            "tier": r[1],
            "memory_key": r[2],
            "content": r[3],
            "metadata": r[4] or {},
            "updated_at": r[5].isoformat() if r[5] else None,
        }
        for r in rows
    ]


def update_profile(tenant_id: str, patch: dict[str, Any], *, user_id: str = "") -> dict[str, Any]:
    if not isinstance(patch, dict) or not patch:
        raise ValueError("patch must be a non-empty object")
    key = f"profile:{user_id}" if user_id else "profile"
    existing: dict[str, Any] = {}
    with tenant_conn(tenant_id) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT content FROM public.memories
                WHERE tenant_id = %s::uuid AND tier = 0 AND memory_key = %s
                ORDER BY updated_at DESC LIMIT 1
                """,
                (tenant_id, key),
            )
            row = cur.fetchone()
            if row and row[0]:
                try:
                    parsed = json.loads(row[0])
                    if isinstance(parsed, dict):
                        existing = parsed
                except Exception:
                    existing = {"_previous": str(row[0])[:1000]}
            existing.update({str(k)[:64]: v for k, v in patch.items()})
            content = json.dumps(existing, ensure_ascii=True)[:4000]
            if row:
                cur.execute(
                    """
                    UPDATE public.memories
                    SET content = %s, metadata = %s::jsonb, updated_at = now()
                    WHERE tenant_id = %s::uuid AND tier = 0 AND memory_key = %s
                    """,
                    (content, json.dumps({"kind": "profile", "user_id": user_id}), tenant_id, key),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO public.memories (tenant_id, tier, memory_key, content, metadata)
                    VALUES (%s::uuid, 0, %s, %s, %s::jsonb)
                    """,
                    (tenant_id, key, content, json.dumps({"kind": "profile", "user_id": user_id})),
                )
    return {"memory_key": key, "profile": existing}


def get_profile(tenant_id: str, *, user_id: str = "") -> dict[str, Any]:
    key = f"profile:{user_id}" if user_id else "profile"
    with tenant_conn(tenant_id) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT content FROM public.memories
                WHERE tenant_id = %s::uuid AND tier = 0 AND memory_key = %s
                ORDER BY updated_at DESC LIMIT 1
                """,
                (tenant_id, key),
            )
            row = cur.fetchone()
    if not row or not row[0]:
        return {}
    try:
        parsed = json.loads(row[0])
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}
