import re
import asyncio
import json
import logging
import os
import uuid
from contextlib import asynccontextmanager
import psycopg
from bullmq import Queue, Worker
from fastapi import FastAPI

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sifi.python_core")

REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
QUEUE_OPTS = {"connection": {"host": REDIS_HOST, "port": REDIS_PORT}}

PG_HOST = os.getenv("PG_HOST", "postgres")
PG_PORT = int(os.getenv("PG_PORT", "5432"))
PG_DB = os.getenv("POSTGRES_DB", "sifi")
PG_USER = os.environ["SIFI_CORE_DB_USER"]
PG_PASSWORD = os.environ["SIFI_CORE_DB_PASSWORD"]

outbound_queue: Queue | None = None
worker: Worker | None = None


def _valid_uuid(val: object) -> str | None:
    if not isinstance(val, str):
        return None
    try:
        return str(uuid.UUID(val))
    except ValueError:
        return None


def persist_user_turn(data: dict) -> None:
    tenant_id = _valid_uuid(data.get("tenant_id"))
    if not tenant_id:
        logger.warning("Skipping DB write: invalid or missing tenant_id")
        return

    conn_id = _valid_uuid(data.get("channel_connection_id"))
    user_id = str(data.get("external_user_id") or data.get("external_chat_id") or "unknown")[:128]
    text = str(data.get("text", ""))[:4000]
    meta = json.dumps({
        "job_id": str(data.get("job_id", ""))[:64],
        "channel_type": str(data.get("channel_type", ""))[:32],
    })

    conninfo = (
        f"host={PG_HOST} port={PG_PORT} dbname={PG_DB} "
        f"user={PG_USER} password={PG_PASSWORD} connect_timeout=5"
    )
    with psycopg.connect(conninfo) as conn:
        with conn.cursor() as cur:
            # Transaction-scoped RLS context; fails closed if unset
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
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
        conn.commit()



def _pg_conninfo() -> str:
    return (
        f"host={PG_HOST} port={PG_PORT} dbname={PG_DB} "
        f"user={PG_USER} password={PG_PASSWORD} connect_timeout=5"
    )


def persist_turn_and_fetch_context(data: dict, limit: int = 6) -> list[dict]:
    tenant_id = _valid_uuid(data.get("tenant_id"))
    conn_id = _valid_uuid(data.get("channel_connection_id"))
    if not tenant_id or not conn_id:
        raise ValueError("Missing or invalid tenant_id / channel_connection_id")

    user_id = str(data.get("external_user_id", "unknown"))[:128]
    chat_id = str(data.get("external_chat_id", ""))[:128]
    text = str(data.get("text", ""))[:4000]
    meta = json.dumps({
        "job_id": str(data.get("job_id", ""))[:64],
        "channel_type": str(data.get("channel_type", ""))[:32],
    })

    rows: list[tuple[str, str]] = []
    with psycopg.connect(_pg_conninfo()) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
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
        conn.commit()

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

    with psycopg.connect(_pg_conninfo()) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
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
        conn.commit()


def generate_reply(data: dict, history: list[dict]) -> str:
    text = str(data.get("text", "")).strip()
    base_url = (os.getenv("LLM_BASE_URL") or "http://172.20.0.1:11434/v1").rstrip("/")
    api_key = os.getenv("LLM_API_KEY", "").strip()
    model = (os.getenv("LLM_MODEL") or "qwen:latest").strip()

    import urllib.request

    messages = [
        {
            "role": "system",
            "content": "You are Sifi, a concise, security-aware multi-tenant assistant.",
        }
    ]
    for item in history[-6:]:
        if item.get("role") in ("user", "assistant"):
            messages.append({"role": item["role"], "content": str(item["content"])[:1500]})
    if text:
        messages.append({"role": "user", "content": text[:1500]})

    req = urllib.request.Request(
        f"{base_url}/chat/completions",
        data=json.dumps(
            {
                "model": model,
                "messages": messages,
                "max_tokens": int(os.getenv("LLM_MAX_TOKENS", "300")),
            }
        ).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            **({"Authorization": f"Bearer {api_key}"} if api_key else {}),
        },
        method="POST",
    )
    llm_timeout = float(os.getenv("LLM_TIMEOUT_SECONDS", "120"))
    with urllib.request.urlopen(req, timeout=llm_timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))

    choices = payload.get("choices") or []
    content = ((choices[0].get("message") or {}).get("content") or "").strip() if choices else ""
    if not content:
        raise RuntimeError(f"Empty LLM response from {base_url} for model={model}")
    return content[:4000]


LINK_CODE_RE = re.compile(r"\b(SIFI-[A-Z]{2}-\d{6})\b", re.IGNORECASE)

def _core_conninfo() -> str:
    host = os.getenv("PG_HOST", "postgres")
    port = os.getenv("PG_PORT", "5432")
    db = os.getenv("POSTGRES_DB", "sifi_db")
    user = os.getenv("SIFI_CORE_DB_USER")
    pw = os.getenv("SIFI_CORE_DB_PASSWORD")
    if not user or not pw:
        raise RuntimeError("Missing SIFI_CORE_DB_USER or SIFI_CORE_DB_PASSWORD")
    return f"host={host} port={port} dbname={db} user={user} password={pw} connect_timeout=5"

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

    with psycopg.connect(_core_conninfo()) as conn:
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

async def handle_inbound(job, token):
    data = getattr(job, "data", {}) or {}
    logger.info("Processing inbound job id=%s", getattr(job, "id", None))

    claim_result = await asyncio.to_thread(claim_binding_from_inbound, data)
    if claim_result is not None:
        conn_id = _valid_uuid(data.get("channel_connection_id"))
        tenant_id = claim_result.get("tenant_id") or _valid_uuid(data.get("tenant_id"))
        logger.info(
            "Binding claim handled job_id=%s claimed=%s tenant_id=%s binding_id=%s",
            getattr(job, "id", None),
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
            out_payload = {
                "job_id": str(getattr(job, "id", "") or data.get("job_id") or ""),
                "direction": "outbound",
                "tenant_id": tenant_id,
                "channel_type": str(data.get("channel_type") or data.get("provider") or "telegram"),
                "channel_connection_id": conn_id,
                "external_chat_id": str(data.get("external_chat_id", "")),
                "text": msg,
            }
            try:
                await outbound_queue.add("telegram.reply", out_payload)
            except Exception as exc:
                logger.warning("Outbound claim ack failed: %s", exc)
        return {"status": "binding_handled", "claimed": bool(claim_result.get("claimed"))}

    job_id = str(getattr(job, "id", "") or data.get("job_id") or "")
    raw_chat_id = str(data.get("external_chat_id") or "").strip()
    conn_id = _valid_uuid(data.get("channel_connection_id"))
    tenant_id = _valid_uuid(data.get("tenant_id"))
    try:
        history = await asyncio.to_thread(persist_turn_and_fetch_context, data, 6)
        reply_text = await asyncio.to_thread(generate_reply, data, history)
        await asyncio.to_thread(persist_assistant_turn, data, reply_text)
    except Exception as exc:
        logger.exception("Inbound turn/reply failed job_id=%s: %s", job_id, exc)
        raise

    if outbound_queue is None or not raw_chat_id or not conn_id or not tenant_id:
        logger.warning(
            "Skipping outbound enqueue job_id=%s queue=%s chat_id=%s conn_id=%s tenant_id=%s",
            job_id,
            outbound_queue is not None,
            raw_chat_id,
            conn_id,
            tenant_id,
        )
        return {"status": "skipped_outbound"}

    if "[sifi-core ready" in reply_text:
        raise RuntimeError(f"Refusing to enqueue legacy stub reply for job_id={job_id}")
    logger.info("llm_reply_meta job_id=%s chars=%d", job_id, len(reply_text))
    out_job_id = f"out-{re.sub(r'^(tg|web|slk)-', '', job_id)}" if job_id else None
    out_payload = {
        "job_id": job_id,
        "direction": "outbound",
        "tenant_id": tenant_id,
        "channel_type": str(data.get("channel_type") or "telegram"),
        "channel_connection_id": conn_id,
        "external_chat_id": raw_chat_id,
        "text": reply_text,
    }
    try:
        if out_job_id:
            await outbound_queue.add("telegram.reply", out_payload, {"jobId": out_job_id})
        else:
            await outbound_queue.add("telegram.reply", out_payload)
        logger.info("Enqueued outbound job_id=%s chat_id=%s", out_job_id, raw_chat_id)
    except Exception as exc:
        logger.exception("Outbound enqueue failed job_id=%s: %s", out_job_id, exc)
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
