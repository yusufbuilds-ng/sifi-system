import asyncio
import json
import logging
import os
import re
from contextlib import asynccontextmanager
from dataclasses import replace
from urllib.parse import unquote, urlparse

import psycopg
from bullmq import Queue, Worker
from fastapi import FastAPI

from .agent import AgentContext, LLMProviderError, run_agent
from .db import describe_pg_target, pg_conninfo, resolve_active_channel_connection, tenant_conn
from .guardrails import TenantIsolationError, redact_secrets, validate_inbound_payload
from .http_security import install_http_security

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sifi.python_core")

def _redis_connection_options() -> dict:
    url_raw = os.getenv("REDIS_URL", "").strip()
    if url_raw:
        parsed = urlparse(url_raw)
        if parsed.scheme not in {"redis", "rediss"} or not parsed.hostname or not parsed.port:
            raise ValueError("Invalid REDIS_URL (expected redis:// or rediss:// with host and explicit port)")
        options: dict = {"host": parsed.hostname, "port": parsed.port}
        username = unquote(parsed.username or "")
        password = unquote(parsed.password or "")
        if username:
            options["username"] = username
        if password:
            options["password"] = password
        if parsed.scheme == "rediss":
            options["ssl"] = True
        return options

    host = os.getenv("REDIS_HOST", "").strip()
    port_raw = os.getenv("REDIS_PORT", "").strip()
    if not host or not port_raw:
        raise ValueError("Missing REDIS_URL (or REDIS_HOST/REDIS_PORT)")
    try:
        port = int(port_raw)
    except ValueError as exc:
        raise ValueError("Invalid REDIS_PORT") from exc
    if port <= 0:
        raise ValueError("Invalid REDIS_PORT")
    options = {"host": host, "port": port}
    username = os.getenv("REDIS_USERNAME", "").strip()
    password = os.getenv("REDIS_PASSWORD")
    if username:
        options["username"] = username
    if password and password.strip():
        options["password"] = password
    if os.getenv("REDIS_TLS", "").strip() == "true":
        options["ssl"] = True
    return options


def _queue_opts() -> dict:
    return {"connection": _redis_connection_options()}

outbound_queue: Queue | None = None
worker: Worker | None = None

LINK_CODE_RE = re.compile(r"\b(SIFI-[A-Z]{2}-\d{6})\b", re.IGNORECASE)
DEGRADED_NOTICE = (
    "Your message was persisted to chat history, but the Sifi model provider is "
    "temporarily unavailable ({reason}). Please retry shortly (job_id: {job_id})."
)


def _groq_api_key_configured() -> bool:
    return bool((os.getenv("GROQ_API_KEY") or os.getenv("LLM_API_KEY") or "").strip())


def _warn_if_groq_missing() -> None:
    if not _groq_api_key_configured():
        logger.warning("GROQ_API_KEY_MISSING GROQ_API_KEY/LLM_API_KEY is not configured; inbound turns will persist with a degraded notice")


def _degraded_notice(job_id: str, reason: str) -> str:
    return DEGRADED_NOTICE.format(reason=reason, job_id=str(job_id)[:64])


def _job_log_id(job, data: dict) -> str:
    return str(getattr(job, "id", "") or data.get("job_id") or "")[:128]


def _is_fk_violation(exc: Exception) -> bool:
    return getattr(exc, "sqlstate", None) == "23503"


def persist_turn_and_fetch_context(ctx: AgentContext, text: str, limit: int = 6) -> list[dict]:
    rows: list[tuple[str, str]] = []
    meta = json.dumps({
        "job_id": ctx.job_id[:64],
        "channel_type": ctx.channel_type[:32],
        "channel_connection_id": ctx.channel_connection_id,
    })
    try:
        with tenant_conn(ctx.tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO chat_history (
                        tenant_id, channel_connection_id, external_user_id, role, content, metadata
                    )
                    VALUES (%s::uuid, %s::uuid, %s, 'user', %s, %s::jsonb)
                    ON CONFLICT DO NOTHING
                    """,
                    (ctx.tenant_id, ctx.channel_connection_id, ctx.external_user_id, text[:4000], meta),
                )
                cur.execute(
                    """
                    SELECT role, content
                    FROM chat_history
                    WHERE tenant_id = %s::uuid
                      AND channel_connection_id = %s::uuid
                      AND external_user_id = %s AND NOT quarantined
                    ORDER BY created_at DESC
                    LIMIT %s
                    """,
                    (ctx.tenant_id, ctx.channel_connection_id, ctx.external_user_id, max(1, min(int(limit), 20))),
                )
                rows = cur.fetchall()
    except Exception as exc:
        target = describe_pg_target()
        logger.error(
            "persist_turn_failed tenant=%s job=%s db_source=%s db_host=%s db_port=%s db_name=%s db_sslmode=%s err=%s",
            ctx.tenant_id,
            ctx.job_id,
            target.get("source", ""),
            target.get("host", ""),
            target.get("port", ""),
            target.get("dbname", ""),
            target.get("sslmode", ""),
            redact_secrets(str(exc))[:300],
        )
        raise
    return [{"role": r, "content": c} for r, c in reversed(rows)]


def persist_assistant_turn(ctx: AgentContext, reply_text: str, *, metadata: dict | None = None) -> None:
    meta_dict = {
        "job_id": ctx.job_id[:64],
        "channel_type": ctx.channel_type[:32],
        "channel_connection_id": ctx.channel_connection_id,
    }
    if metadata:
        meta_dict.update(metadata)
    meta = json.dumps(meta_dict)
    with tenant_conn(ctx.tenant_id) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO chat_history (
                    tenant_id, channel_connection_id, external_user_id, role, content, metadata
                )
                VALUES (%s::uuid, %s::uuid, %s, 'assistant', %s, %s::jsonb)
                ON CONFLICT DO NOTHING
                """,
                (ctx.tenant_id, ctx.channel_connection_id, ctx.external_user_id, reply_text[:4000], meta),
            )


def claim_binding_from_inbound(ctx: AgentContext, data: dict) -> dict | None:
    text = str(data.get("text") or "")
    raw_code = str(data.get("link_code") or "")
    match = LINK_CODE_RE.search(raw_code or text)
    if not match:
        return None
    if not raw_code and "/link" not in text.lower():
        return None

    link_code = match.group(1).upper()
    with psycopg.connect(pg_conninfo()) as conn:
        with conn.cursor() as cur:
            # Binding claim is a controlled DB function; it resolves/validates the code.
            # We still pass only validated channel identity fields from the inbound payload.
            cur.execute(
                "SELECT binding_id, tenant_id, status FROM public.claim_channel_binding(%s, %s, %s, %s)",
                (link_code, ctx.channel_type, ctx.external_chat_id, ctx.external_user_id),
            )
            row = cur.fetchone()
        conn.commit()

    if not row:
        return {"claimed": False, "status": "blind_noop"}
    claimed_tenant = str(row[1])
    if claimed_tenant != ctx.tenant_id:
        # Fail closed: do not cross tenant boundaries on binding responses.
        logger.warning("binding_tenant_mismatch job=%s payload_tenant=%s claimed_tenant=[redacted]", ctx.job_id, ctx.tenant_id)
        return {"claimed": False, "status": "tenant_mismatch"}
    return {"claimed": True, "binding_id": str(row[0]), "tenant_id": claimed_tenant, "status": str(row[2])}


def _make_outbound_payload(ctx: AgentContext, text: str) -> dict:
    return {
        "job_id": ctx.job_id,
        "direction": "outbound",
        "tenant_id": ctx.tenant_id,
        "channel_type": ctx.channel_type,
        "channel_connection_id": ctx.channel_connection_id,
        "external_chat_id": ctx.external_chat_id,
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
    logger.info("Enqueued outbound job_id=%s channel=%s", out_job_id, payload.get("channel_type"))
    return True


def telegram_membership(ctx, member):
    sender = ctx.external_user_id
    if not re.fullmatch(r"[1-9][0-9]{0,15}", sender) or ctx.external_chat_id != sender:
        return None
    with tenant_conn(ctx.tenant_id) as conn, conn.cursor() as cur:
        cur.execute("SELECT tenant_id,user_id,role FROM public.telegram_actor(%s,%s)",
                    (ctx.channel_connection_id, int(sender)))
        row = cur.fetchone()
        if not row or str(row[0]) != ctx.tenant_id or str(row[1]) != member:
            return None
        return row[2] if row[2] in ("owner","admin","member") else None


async def handle_inbound(job, token):
    data = getattr(job, "data", {}) or {}
    job_log_id = _job_log_id(job, data)
    try:
        ctx = AgentContext.from_payload(data)
    except TenantIsolationError as exc:
        # Fail closed before any agent/LLM/memory/tool work.
        logger.warning("Rejected inbound job_id=%s reason=%s", job_log_id, redact_secrets(str(exc))[:200])
        return {"status": "rejected", "reason": "tenant_isolation"}

    data = dict(data)
    data.pop("verified_user_id", None)
    data.pop("verified_role", None)
    if ctx.channel_type == "telegram":
        role = await asyncio.to_thread(telegram_membership, ctx, data.get("member_id"))
        if not role:
            return {"status": "rejected", "reason": "membership"}
        # Messaging transports have no verified admin source IP.
        data.update(verified_role="member", verified_user_id=data["member_id"])
        ctx = replace(ctx, external_user_id="tg:" + data["member_id"])

    logger.info("Processing inbound job id=%s channel=%s tenant=%s", ctx.job_id or job_log_id, ctx.channel_type, ctx.tenant_id)

    try:
        verified_conn_id = ctx.channel_connection_id if ctx.channel_type == "telegram" else await asyncio.to_thread(
            resolve_active_channel_connection, ctx.tenant_id, ctx.channel_connection_id
        )
    except Exception as exc:
        logger.error(
            "channel_connection_lookup_failed job_id=%s tenant=%s err=%s",
            ctx.job_id, ctx.tenant_id, redact_secrets(str(exc))[:200],
        )
        return {"status": "quarantined", "reason": "channel_connection_lookup_failed"}

    if not verified_conn_id:
        logger.warning(
            "inbound_terminal channel_connection_unavailable job_id=%s tenant=%s channel=%s supplied_id=%s",
            ctx.job_id, ctx.tenant_id, ctx.channel_type, ctx.channel_connection_id,
        )
        return {"status": "quarantined", "reason": "channel_connection_unavailable"}

    if verified_conn_id != ctx.channel_connection_id:
        logger.warning(
            "inbound_channel_connection_rebound job_id=%s tenant=%s supplied_id=%s verified_id=%s",
            ctx.job_id, ctx.tenant_id, ctx.channel_connection_id, verified_conn_id,
        )
        ctx = replace(ctx, channel_connection_id=verified_conn_id)
        data = {**data, "channel_connection_id": verified_conn_id}

    claim_result = None if ctx.channel_type == "telegram" else await asyncio.to_thread(claim_binding_from_inbound, ctx, data)
    if claim_result is not None:
        if outbound_queue is not None and claim_result.get("claimed") and claim_result.get("tenant_id") == ctx.tenant_id:
            payload = _make_outbound_payload(ctx, "Channel binding confirmed.")
            try:
                await _enqueue_outbound(payload, ctx.job_id)
            except Exception as exc:
                logger.warning("Outbound claim ack failed job_id=%s err=%s", ctx.job_id, redact_secrets(str(exc))[:200])
        elif outbound_queue is not None and not claim_result.get("claimed") and str(data.get("link_code") or "").strip():
            # Only ack explicit link attempts; avoid blind responses.
            payload = _make_outbound_payload(ctx, "Unable to process link code with the current channel state.")
            try:
                await _enqueue_outbound(payload, ctx.job_id)
            except Exception as exc:
                logger.warning("Outbound claim nack failed job_id=%s err=%s", ctx.job_id, redact_secrets(str(exc))[:200])
        return {"status": "binding_handled", "claimed": bool(claim_result.get("claimed"))}

    text = str(data.get("text") or "").strip()[:4000]
    try:
        history = await asyncio.to_thread(persist_turn_and_fetch_context, ctx, text, 6)
    except TenantIsolationError as exc:
        logger.warning("Tenant isolation failure job_id=%s err=%s", ctx.job_id, redact_secrets(str(exc))[:200])
        return {"status": "rejected", "reason": "tenant_isolation"}
    except Exception as exc:
        if _is_fk_violation(exc):
            logger.warning(
                "inbound_terminal foreign_key_violation job_id=%s tenant=%s channel_connection_id=%s err=%s",
                ctx.job_id, ctx.tenant_id, ctx.channel_connection_id, redact_secrets(str(exc))[:200],
            )
            return {"status": "quarantined", "reason": "foreign_key_violation"}
        logger.error("Inbound user turn persist failed job_id=%s err=%s", ctx.job_id, redact_secrets(str(exc))[:300])
        raise

    agent_result = None
    degraded_reason = None
    try:
        agent_result = await asyncio.to_thread(run_agent, data, history, context=ctx)
        reply_text = (agent_result.text or "").strip()
        if not reply_text:
            raise RuntimeError("Empty agent reply")
        await asyncio.to_thread(persist_assistant_turn, ctx, reply_text)
    except LLMProviderError as exc:
        degraded_reason = exc.reason
        logger.warning("llm_provider_unavailable job_id=%s reason=%s", ctx.job_id, degraded_reason)
        reply_text = _degraded_notice(ctx.job_id, degraded_reason)
        await asyncio.to_thread(
            persist_assistant_turn,
            ctx,
            reply_text,
            metadata={"status": "degraded", "fallback_reason": degraded_reason, "retryable": True},
        )
    except TenantIsolationError as exc:
        logger.warning("Tenant isolation failure job_id=%s err=%s", ctx.job_id, redact_secrets(str(exc))[:200])
        return {"status": "rejected", "reason": "tenant_isolation"}
    except Exception as exc:
        if _is_fk_violation(exc):
            logger.warning(
                "inbound_terminal foreign_key_violation job_id=%s tenant=%s channel_connection_id=%s err=%s",
                ctx.job_id, ctx.tenant_id, ctx.channel_connection_id, redact_secrets(str(exc))[:200],
            )
            return {"status": "quarantined", "reason": "foreign_key_violation"}
        logger.error("Inbound turn/reply failed job_id=%s err=%s", ctx.job_id, redact_secrets(str(exc))[:300])
        raise

    if not degraded_reason and "[sifi-core ready" in reply_text:
        raise RuntimeError("Refusing to enqueue legacy stub reply")

    out_payload = _make_outbound_payload(ctx, reply_text)
    if ctx.channel_type == "telegram":
        out_payload["member_id"] = data["verified_user_id"]
    try:
        await _enqueue_outbound(out_payload, ctx.job_id)
    except Exception as exc:
        if degraded_reason:
            logger.warning("Degraded notice outbound enqueue failed job_id=%s reason=%s err=%s", ctx.job_id, degraded_reason, redact_secrets(str(exc))[:200])
            return {"status": "degraded", "reason": degraded_reason, "outbound": "failed"}
        logger.error("Outbound enqueue failed job_id=%s err=%s", ctx.job_id, redact_secrets(str(exc))[:300])
        raise
    logger.info("agent_reply_meta job_id=%s chars=%d tools=%s loop=%s", ctx.job_id, len(reply_text), getattr(agent_result, "tools_used", []), getattr(agent_result, "loop_reason", "degraded"))
    return {"status": "degraded", "reason": degraded_reason} if degraded_reason else {"status": "ok"}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global outbound_queue, worker
    _warn_if_groq_missing()
    try:
        queue_opts = _queue_opts()
    except Exception as exc:
        logger.error("BullMQ startup config failed err=%s", redact_secrets(str(exc))[:200])
        raise
    outbound_queue = Queue("sifi-outbound", queue_opts)
    worker = Worker("sifi-inbound", handle_inbound, queue_opts)
    worker.on("error", lambda err: logger.error(
        "BullMQ worker error: %s", redact_secrets(str(err))[:200]
    ))
    worker.on("failed", lambda job, err: logger.error(
        "BullMQ job failed id=%s queue=sifi-inbound err=%s",
        _job_log_id(job, getattr(job, "data", {}) or {}),
        redact_secrets(str(err))[:300],
    ))
    conn = queue_opts["connection"]
    logger.info(
        "BullMQ worker ready queue=sifi-inbound outbound=sifi-outbound redis_host=%s redis_port=%s redis_tls=%s",
        conn.get("host"),
        conn.get("port"),
        bool(conn.get("ssl")),
    )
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


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
install_http_security(app)


@app.get("/health")
async def health():
    return {"ok": True}
