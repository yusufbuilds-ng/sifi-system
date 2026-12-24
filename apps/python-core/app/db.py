import os
import uuid
from contextlib import contextmanager
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import psycopg


def _env_first(*names: str) -> str | None:
    for name in names:
        value = os.getenv(name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _is_local_host(host: str) -> bool:
    normalized = (host or "").strip().lower()
    return normalized in {"localhost", "127.0.0.1", "::1", "postgres"}


def _sslmode_from_env_or_url(url: str) -> str | None:
    mode = (_env_first("PGSSLMODE", "DB_SSLMODE") or "").lower()
    db_ssl = (os.getenv("DB_SSL") or "").strip().lower()
    if mode in {"disable", "false"} or db_ssl == "false":
        return "disable"
    if mode in {"require", "no-verify"} or db_ssl == "true":
        return "require"

    try:
        parts = urlsplit(url)
    except ValueError:
        return None

    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    url_mode = (query.get("sslmode") or "").strip().lower()
    if url_mode:
        return url_mode

    host = (parts.hostname or "").strip().lower()
    if host and not _is_local_host(host):
        return "require"
    return None


def _normalize_database_url(url: str) -> str:
    normalized = url.strip()
    if normalized.startswith("postgres://"):
        normalized = "postgresql://" + normalized[len("postgres://"):]
    return normalized


def _database_url_conninfo(url: str) -> str:
    normalized = _normalize_database_url(url)
    sslmode = _sslmode_from_env_or_url(normalized)
    if not sslmode:
        return normalized

    parts = urlsplit(normalized)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if query.get("sslmode"):
        return normalized
    query["sslmode"] = sslmode
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def _fallback_conninfo() -> str:
    host = _env_first("PG_HOST", "PGHOST", "POSTGRES_HOST") or "postgres"
    port = _env_first("PG_PORT", "PGPORT", "POSTGRES_PORT") or "5432"
    db = _env_first("POSTGRES_DB", "PGDATABASE") or "sifi_db"
    user = _env_first("SIFI_CORE_DB_USER", "POSTGRES_USER", "PGUSER")
    password = _env_first("SIFI_CORE_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD")
    missing = []
    if not user:
        missing.append("SIFI_CORE_DB_USER/POSTGRES_USER/PGUSER")
    if not password:
        missing.append("SIFI_CORE_DB_PASSWORD/POSTGRES_PASSWORD/PGPASSWORD")
    if missing:
        raise RuntimeError(f"Missing DB config: set DATABASE_URL or {', '.join(missing)}")
    return " ".join(
        [
            f"host={host}",
            f"port={port}",
            f"dbname={db}",
            f"user={user}",
            f"password={password}",
            "connect_timeout=5",
        ]
    )


def pg_conninfo() -> str:
    database_url = (os.getenv("DATABASE_URL") or "").strip()
    if database_url:
        return _database_url_conninfo(database_url)
    return _fallback_conninfo()


def describe_pg_target() -> dict[str, str]:
    """Redacted DB target metadata for logs (never includes credentials)."""
    database_url = (os.getenv("DATABASE_URL") or "").strip()
    if database_url:
        normalized = _normalize_database_url(database_url)
        try:
            parts = urlsplit(normalized)
            query = dict(parse_qsl(parts.query, keep_blank_values=True))
            sslmode = _sslmode_from_env_or_url(normalized) or query.get("sslmode") or ""
            return {
                "source": "DATABASE_URL",
                "host": parts.hostname or "",
                "port": str(parts.port or ""),
                "dbname": (parts.path or "").lstrip("/"),
                "sslmode": sslmode,
            }
        except Exception:
            return {"source": "DATABASE_URL", "host": "", "port": "", "dbname": "", "sslmode": ""}
    return {
        "source": "env",
        "host": _env_first("PG_HOST", "PGHOST", "POSTGRES_HOST") or "postgres",
        "port": _env_first("PG_PORT", "PGPORT", "POSTGRES_PORT") or "5432",
        "dbname": _env_first("POSTGRES_DB", "PGDATABASE") or "sifi_db",
        "sslmode": "",
    }


def valid_uuid(val: object) -> str | None:
    if not isinstance(val, str):
        return None
    try:
        return str(uuid.UUID(val))
    except (ValueError, TypeError, AttributeError):
        return None


def resolve_active_channel_connection(tenant_id: str, preferred_id: str | None = None) -> str | None:
    tid = valid_uuid(tenant_id)
    if not tid:
        return None
    pref = valid_uuid(preferred_id) if preferred_id else None
    with tenant_conn(tid) as conn:
        with conn.cursor() as cur:
            if pref:
                cur.execute(
                    """SELECT id FROM public.channel_connections
                       WHERE id = %s::uuid AND tenant_id = %s::uuid AND channel_type = 'web'
                         AND is_active = true AND revoked_at IS NULL""",
                    (pref, tid),
                )
                row = cur.fetchone()
                if row:
                    return str(row[0])
            cur.execute(
                """SELECT id FROM public.channel_connections
                   WHERE tenant_id = %s::uuid AND channel_type = 'web'
                     AND is_active = true AND revoked_at IS NULL
                   ORDER BY created_at DESC NULLS LAST LIMIT 1""",
                (tid,),
            )
            row = cur.fetchone()
            return str(row[0]) if row else None


@contextmanager
def tenant_conn(tenant_id: str):
    tid = valid_uuid(tenant_id)
    if not tid:
        raise ValueError("Missing or invalid tenant_id")
    conninfo = pg_conninfo()
    with psycopg.connect(conninfo) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tid,))
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
