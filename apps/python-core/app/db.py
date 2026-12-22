import os
import uuid
from contextlib import contextmanager

import psycopg


def pg_conninfo() -> str:
    host = os.getenv("PG_HOST", "postgres")
    port = os.getenv("PG_PORT", "5432")
    db = os.getenv("POSTGRES_DB", "sifi_db")
    user = os.environ["SIFI_CORE_DB_USER"]
    pw = os.environ["SIFI_CORE_DB_PASSWORD"]
    return f"host={host} port={port} dbname={db} user={user} password={pw} connect_timeout=5"


def valid_uuid(val: object) -> str | None:
    if not isinstance(val, str):
        return None
    try:
        return str(uuid.UUID(val))
    except (ValueError, TypeError, AttributeError):
        return None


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
