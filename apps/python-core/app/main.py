import asyncio
import json
import logging
import os
import re
from contextlib import asynccontextmanager

import psycopg
from bullmq import Queue, Worker
from fastapi import FastAPI

from .agent import run_agent
from .db import pg_conninfo, tenant_conn, valid_uuid

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sifi.python_core")

REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
QUEUE_OPTS = {"connection": {"host": REDIS_HOST, "port": REDIS_PORT}}

outbound_queue: Queue | None = None
worker: Worker | None = None

_valid_uuid = valid_uuid


def persist_turn_and_fetch_context(data: dict, limit: int = 6) -> list[dict]:
    tenant_id = _valid_uuid(data.get("tenant_id"))
    conn_id = _valid_uuid(data.get("channel_connection_id"))
    if not tenant_id or not conn_id:
        raise ValueError("Missing or invalid tenant_id / channel_connection_id")

    user_id = str(data.get("external_user_id", "unknown"))[:128]
    text = str(data.get("text", ""))[:4000]
    meta = json.dumps({
        "job_id": str(data.get("job_id", ""))[:64],
        "channel_type": str(data.get("channel_type", ""))[:32],
    })

    rows: list[tuple[str, str]] = []
    with tenant_conn(tenant_id) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO chat_history (
                    tenant_id, channel_connection_id, external_user_id, role, content, metadata
                )
                VALUES (%s::uuid, %s::uuid, %s, 'user', %s, %s::jsonb)
                ON CONFLICT DO NOTHING
                """,
                (tenant_id, conn_id, user_id, text, meta),
            )
            cur.execute(
                """
                SELECT role, content
                FROM chat_history
                WHERE external_user_id = %s
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (user_id, limit),
            )
            rows = cur.fetchall()

    return [{"role": r, "content": c} for r, c in reversed(rows)]


def persist_assistant_turn(data: dict, reply_text: str) -> None:
    tenant_id = _valid_uuid(data.get("tenant_id"))
    conn_id = _valid_uuid(data.get("channel_connection_id"))
    if not tenant_id or not conn_id:
        raise ValueError("Missing or invalid tenant_id / channel_connection_id")

    user_id = str(data.get("external_user_id", "unknown"))[:128]
    meta = json.dumps({
        "job_id": str(data.get("job_id", ""))[:64],
        "channel_type": str(data.get("channel_type", ""))[:32],
    })

    with tenant_conn(tenant_id) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO chat_history (
                    tenant_id, channel_connection_id, external_user_id, role, content, metadata
                )
                VALUES (%s::uuid, %s::uuid, %s, 'assistant', %s, %s::jsonb)
                ON CONFLICT DO NOTHING
                """,
                (tenant_id, conn_id, user_id, reply_text[:4000], meta),
            )


LINK_CODE_RE = re.compile(r"\b(SIFI-[A-Z]{2}-\d{6})\b", re.IGNORECASE)


def claim_binding_from_inbound(data: dict) -> dict | None:
    text = str(data.get("text") or "")
    raw_code = str(data.get("link_code") or "")
    match = LINK_CODE_RE.search(raw_code or text)
    if not match:
        return None
    if not raw_code and "/link" not in text.lower():
        return None

    link_code = match.group(1).upper()
    channel_type = str(data.get("channel_type") or data.get("provider") or "telegram").lower()
    chat_id = str(data.get("external_chat_id") or "").strip()
    user_id = str(data.get("external_user_id") or "unknown").strip() or "unknown"
    if not chat_id:
        return {"claimed": False, "status": "ignored"}

    with psycopg.connect(pg_conninfo()) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT binding_id, tenant_id, status FROM public.claim_channel_binding(%s, %s, %s, %s)",
                (link_code, channel_type, chat_id, user_id),
            )
            row = cur.fetchone()
        conn.commit()

    if not row:
        return {"claimed": False, "status": "blind_noop"}
    return {
        "claimed": True,
        "binding_id": str(row[0]),
        "tenant_id": str(row[1]),
        "status": str(row[2]),
    }


def _make_outbound_payload(data: dict, tenant_id: str, conn_id: str, chat_id: str, text: str) -> dict:
    return {
        "job_id": str(data.get("job_id", "") or ""),
        "direction": "outbound",
        "tenant_id": tenant_id,
        "channel_type": str(data.get("channel_type") or data.get("provider") or "telegram"),
        "channel_connection_id": conn_id,
        "external_chat_id": chat_id,
        "text": text[:4000],
    }


async def _enqueue_outbound(payload: dict, source_job_id: str) -> bool:
    if outbound_queue is None:
        return False
    out_job_id = f"out-{re.sub(r'^(tg|web|slk)-', '', source_job_id)}" if source_job_id else None
    if out_job_id:
        await outbound_queue.add("sifi.reply", payload, {"jobId": out_job_id})
    else:
        await outbound_queue.add("sifi.reply", payload)
    logger.info("Enqueued outbound job_id=%s chat_id=%s channel=%s", out_job_id, payload.get("external_chat_id"), payload.get("channel_type"))
    return True


async def handle_inbound(job, token):
    data = getattr(job, "data", {}) or {}
    job_id = str(getattr(job, "id", "") or data.get("job_id") or "")
    logger.info("Processing inbound job id=%s channel=%s", job_id, data.get("channel_type"))

    claim_result = await asyncio.to_thread(claim_binding_from_inbound, data)
    if claim_result is not None:
        conn_id = _valid_uuid(data.get("channel_connection_id"))
        tenant_id = claim_result.get("tenant_id") or _valid_uuid(data.get("tenant_id"))
        logger.info(
            "Binding claim handled job_id=%s claimed=%s tenant_id=%s binding_id=%s",
            job_id,
            bool(claim_result.get("claimed")),
            tenant_id,
            claim_result.get("binding_id"),
        )
        if outbound_queue is not None and conn_id and tenant_id and data.get("external_chat_id"):
            msg = (
                "Channel binding confirmed."
                if claim_result.get("claimed")
                else "Unable to process link code with the current channel state."
            )
            payload = _make_outbound_payload(
                data, str(tenant_id), conn_id, str(data.get("external_chat_id", "")), msg
            )
            try:
                await _enqueue_outbound(payload, job_id)
            except Exception as exc:
                logger.warning("Outbound claim ack failed: %s", exc)
        return {"status": "binding_handled", "claimed": bool(claim_result.get("claimed"))}

    conn_id = _valid_uuid(data.get("channel_connection_id"))
    tenant_id = _valid_uuid(data.get("tenant_id"))
    raw_chat_id = str(data.get("external_chat_id") or "").strip()

    try:
        history = await asyncio.to_thread(persist_turn_and_fetch_context, data, 6)
        agent_result = await asyncio.to_thread(run_agent, data, history)
        reply_text = (agent_result.text or "").strip()
        if not reply_text:
            raise RuntimeError(f"Empty agent reply for job_id={job_id}")
        await asyncio.to_thread(persist_assistant_turn, data, reply_text)
    except Exception as exc:
        logger.exception("Inbound turn/reply failed job_id=%s: %s", job_id, exc)
        raise

    if not raw_chat_id or not conn_id or not tenant_id:
        logger.warning(
            "Skipping outbound enqueue job_id=%s queue=%s chat_id=%s conn_id=%s tenant_id=%s",
            job_id, outbound_queue is not None, raw_chat_id, conn_id, tenant_id,
        )
        return {"status": "skipped_outbound"}

    if "[sifi-core ready" in reply_text:
        raise RuntimeError(f"Refusing to enqueue legacy stub reply for job_id={job_id}")
    logger.info("agent_reply_meta job_id=%s chars=%d tools=%s loop=%s", job_id, len(reply_text), agent_result.tools_used, agent_result.loop_reason)

    out_payload = _make_outbound_payload(data, tenant_id, conn_id, raw_chat_id, reply_text)
    try:
        await _enqueue_outbound(out_payload, job_id)
    except Exception as exc:
        logger.exception("Outbound enqueue failed job_id=%s: %s", job_id, exc)
        raise
    return {"status": "ok"}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global outbound_queue, worker
    outbound_queue = Queue("sifi-outbound", QUEUE_OPTS)
    worker = Worker("sifi-inbound", handle_inbound, QUEUE_OPTS)
    logger.info("BullMQ worker ready on sifi-inbound")
    await asyncio.sleep(0.2)
    try:
        yield
    finally:
        if worker is not None:
            close_fn = getattr(worker, "close", None)
            if callable(close_fn):
                res = close_fn()
                if asyncio.iscoroutine(res):
                    await res
        if outbound_queue is not None:
            close_q = getattr(outbound_queue, "close", None)
            if callable(close_q):
                res = close_q()
                if asyncio.iscoroutine(res):
                    await res


app = FastAPI(lifespan=lifespan)


@app.get("/health")
async def health():
    return {"ok": True, "service": "python-core"}
