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
PG_USER = os.getenv("SIFI_PYTHON_USER", "sifi_python")
PG_PASSWORD = os.getenv("SIFI_PYTHON_PASSWORD", "change_me_python")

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
    base_url = os.getenv("LLM_BASE_URL", "").rstrip("/")
    api_key = os.getenv("LLM_API_KEY", "")
    model = os.getenv("LLM_MODEL", "")

    if base_url and model:
        try:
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

            req = urllib.request.Request(
                f"{base_url}/chat/completions",
                data=json.dumps({
                        "model": model,
                        "messages": messages,
                        "max_tokens": int(os.getenv("LLM_MAX_TOKENS", "300")),
                    }).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    **({"Authorization": f"Bearer {api_key}"} if api_key else {}),
                },
                method="POST",
            )
            llm_timeout = float(os.getenv("LLM_TIMEOUT_SECONDS", "60"))
            with urllib.request.urlopen(req, timeout=llm_timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                content = payload["choices"][0]["message"]["content"].strip()
                if content:
                    return content[:4000]
        except Exception as exc:
            logger.warning("LLM fallback engaged: %s", exc)

    turns_seen = len(history)
    return f"[sifi-core ready | ctx={turns_seen}] Received: {text[:400]}"


async def handle_inbound(job, token):
    data = getattr(job, "data", {}) or {}
    logger.info("Processing inbound job id=%s", getattr(job, "id", None))

    history = await asyncio.to_thread(persist_turn_and_fetch_context, data, 6)
    reply_text = await asyncio.to_thread(generate_reply, data, history)
    await asyncio.to_thread(persist_assistant_turn, data, reply_text)

    if outbound_queue is not None:
        out_payload = {
            "job_id": data.get("job_id"),
            "direction": "outbound",
            "tenant_id": _valid_uuid(data.get("tenant_id")),
            "channel_type": "telegram",
            "channel_connection_id": _valid_uuid(data.get("channel_connection_id")),
            "external_chat_id": str(data.get("external_chat_id", "")),
            "text": reply_text,
        }
        try:
            await outbound_queue.add(
                "telegram.reply",
                out_payload,
                {"jobId": f"out-{data.get('job_id')}"},
            )
        except TypeError:
            await outbound_queue.add("telegram.reply", out_payload)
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
