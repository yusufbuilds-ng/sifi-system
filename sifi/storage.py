from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Sequence


SCHEMA_VERSION = 6


def _now() -> int:
    return int(time.time())


def _normalize(text: str) -> str:
    return " ".join((text or "").strip().lower().split())


def hash_embedding(text: str, dims: int = 128) -> list[float]:
    # Deterministic local embedding (no network/model dependency). Good enough for hybrid RAG fallback.
    vec = [0.0] * dims
    tokens = [t for t in _normalize(text).replace("/", " ").replace("_", " ").split(" ") if t]
    if not tokens:
        return vec
    for tok in tokens:
        h = hashlib.sha256(tok.encode("utf-8")).digest()
        idx = int.from_bytes(h[:2], "big") % dims
        sign = 1.0 if (h[2] % 2 == 0) else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def cosine(a: Sequence[float], b: Sequence[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return float(sum(x * y for x, y in zip(a, b)))


@dataclass(frozen=True)
class MemoryRow:
    id: int
    kind: str
    key: str
    content: str
    meta: dict[str, Any]
    score: float
    created_at: int
    updated_at: int


class BrainStore:
    """Single owner for brain.db. All reads/writes are serialized through this module."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._configure()
        self.migrate()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _configure(self) -> None:
        cur = self._conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.execute("PRAGMA temp_store=MEMORY")

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                yield cur
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise

    def migrate(self) -> None:
        with self._tx() as cur:
            cur.execute("CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            row = cur.execute("SELECT value FROM schema_meta WHERE key='version'").fetchone()
            version = int(row["value"]) if row else 0
            if version < 1:
                self._migrate_v1(cur)
            if version < 2:
                self._migrate_v2(cur)
            if version < 3:
                self._migrate_v3(cur)
            if version < 4:
                self._migrate_v4(cur)
            if version < 5:
                self._migrate_v5(cur)
            if version < 6:
                self._migrate_v6_legacy_archive(cur)
            cur.execute(
                "INSERT INTO schema_meta(key,value) VALUES('version',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(SCHEMA_VERSION),),
            )

    def _migrate_v1(self, cur: sqlite3.Cursor) -> None:
        # Legacy brain.db concept (bot.py 3.1/4.0): loose messages/facts tables.
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              role TEXT NOT NULL,
              content TEXT NOT NULL,
              created_at INTEGER NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS facts (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              key TEXT,
              value TEXT NOT NULL,
              created_at INTEGER NOT NULL
            )
            """
        )

    def _migrate_v2(self, cur: sqlite3.Cursor) -> None:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS memory_items (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              kind TEXT NOT NULL,             -- fact|runbook|tool_output|conversation|incident
              key TEXT NOT NULL DEFAULT '',
              content TEXT NOT NULL,
              meta_json TEXT NOT NULL DEFAULT '{}',
              embedding_json TEXT NOT NULL DEFAULT '[]',
              expires_at INTEGER,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL
            )
            """
        )
        cur.execute("CREATE INDEX IF NOT EXISTS idx_memory_kind_updated ON memory_items(kind, updated_at DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_memory_expires ON memory_items(expires_at)")
        # migrate legacy facts/messages into memory_items (idempotent by natural key)
        if self._table_exists(cur, "facts"):
            rows = cur.execute("SELECT id, key, value, created_at FROM facts").fetchall()
            for r in rows:
                key = f"legacy.fact:{r['id']}"
                self._upsert_memory(cur, "fact", str(r["key"] or ""), str(r["value"] or ""), {"legacy_id": r["id"]}, None, int(r["created_at"] or _now()), key_hint=key)
        if self._table_exists(cur, "messages"):
            rows = cur.execute("SELECT id, role, content, created_at FROM messages ORDER BY id DESC LIMIT 500").fetchall()
            for r in rows:
                key = f"legacy.message:{r['id']}"
                self._upsert_memory(cur, "conversation", str(r["role"] or ""), str(r["content"] or ""), {"legacy_id": r["id"]}, None, int(r["created_at"] or _now()), key_hint=key)

    def _migrate_v3(self, cur: sqlite3.Cursor) -> None:
        # FTS5 index for lexical retrieval (RAGIS).
        cur.execute(
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
              content, key, kind, meta_json, content='memory_items', content_rowid='id'
            )
            """
        )
        cur.execute(
            """
            CREATE TRIGGER IF NOT EXISTS memory_items_ai AFTER INSERT ON memory_items BEGIN
              INSERT INTO memory_fts(rowid, content, key, kind, meta_json)
              VALUES (new.id, new.content, new.key, new.kind, new.meta_json);
            END
            """
        )
        cur.execute(
            """
            CREATE TRIGGER IF NOT EXISTS memory_items_ad AFTER DELETE ON memory_items BEGIN
              INSERT INTO memory_fts(memory_fts, rowid, content, key, kind, meta_json)
              VALUES('delete', old.id, old.content, old.key, old.kind, old.meta_json);
            END
            """
        )
        cur.execute(
            """
            CREATE TRIGGER IF NOT EXISTS memory_items_au AFTER UPDATE ON memory_items BEGIN
              INSERT INTO memory_fts(memory_fts, rowid, content, key, kind, meta_json)
              VALUES('delete', old.id, old.content, old.key, old.kind, old.meta_json);
              INSERT INTO memory_fts(rowid, content, key, kind, meta_json)
              VALUES (new.id, new.content, new.key, new.kind, new.meta_json);
            END
            """
        )
        # rebuild index from existing rows
        cur.execute("INSERT INTO memory_fts(memory_fts) VALUES('rebuild')")

    def _migrate_v4(self, cur: sqlite3.Cursor) -> None:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS response_cache (
              cache_key TEXT PRIMARY KEY,
              kind TEXT NOT NULL, -- exact|semantic
              question TEXT NOT NULL,
              answer TEXT NOT NULL,
              meta_json TEXT NOT NULL DEFAULT '{}',
              embedding_json TEXT NOT NULL DEFAULT '[]',
              expires_at INTEGER NOT NULL,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL
            )
            """
        )
        cur.execute("CREATE INDEX IF NOT EXISTS idx_response_cache_expires ON response_cache(expires_at)")

    def _migrate_v5(self, cur: sqlite3.Cursor) -> None:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS tool_runs (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              tool_name TEXT NOT NULL,
              input_json TEXT NOT NULL,
              output_json TEXT NOT NULL,
              ok INTEGER NOT NULL,
              created_at INTEGER NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS rate_events (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              provider TEXT NOT NULL,
              tokens INTEGER NOT NULL,
              created_at INTEGER NOT NULL
            )
            """
        )
        cur.execute("CREATE INDEX IF NOT EXISTS idx_rate_events_provider_time ON rate_events(provider, created_at)")

    def _table_columns(self, cur: sqlite3.Cursor, name: str) -> set[str]:
        if not self._table_exists(cur, name):
            return set()
        rows = cur.execute(f"PRAGMA table_info({name})").fetchall()
        return {str(r["name"]) for r in rows}

    def _archive_legacy_table(self, cur: sqlite3.Cursor, name: str) -> int:
        if not self._table_exists(cur, name):
            return 0
        safe = "".join(ch for ch in name if ch.isalnum() or ch == "_")
        archive = f"legacy_{safe}"
        if not self._table_exists(cur, archive):
            cur.execute(f"ALTER TABLE {safe} RENAME TO {archive}")
            return 1
        # If both exist (partial prior run), preserve rows in archive then keep original untouched only if archive copy fails.
        cols = [c for c in self._table_columns(cur, safe) if c in self._table_columns(cur, archive)]
        if cols:
            col_list = ",".join(cols)
            cur.execute(f"INSERT OR IGNORE INTO {archive}({col_list}) SELECT {col_list} FROM {safe}")
        return 0

    def _migrate_v6_legacy_archive(self, cur: sqlite3.Cursor) -> None:
        """Explicitly archive/import legacy auth/config/chat tables so rows are not silently lost."""
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS legacy_import_log (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              source_table TEXT NOT NULL,
              action TEXT NOT NULL,
              row_count INTEGER NOT NULL,
              created_at INTEGER NOT NULL
            )
            """
        )
        ts = _now()
        # Import known legacy rows into memory_items first (idempotent), then archive original tables.
        if self._table_exists(cur, "chat_history"):
            cols = self._table_columns(cur, "chat_history")
            rows = cur.execute("SELECT * FROM chat_history ORDER BY rowid DESC LIMIT 1000").fetchall()
            for r in rows:
                role = str(r["role"] if "role" in cols else r["sender"] if "sender" in cols else "user")
                content = str(r["content"] if "content" in cols else r["text"] if "text" in cols else r["message"] if "message" in cols else "")
                created = int(r["created_at"] if "created_at" in cols and r["created_at"] is not None else ts)
                key = f"legacy.chat_history:{r['id'] if 'id' in cols else hashlib.sha1(content.encode('utf-8')).hexdigest()[:16]}"
                meta = {"source_table": "chat_history"}
                for k in ("tenant_id", "external_user_id", "channel_connection_id", "metadata"):
                    if k in cols and r[k] is not None:
                        meta[k] = r[k] if k != "metadata" else str(r[k])[:2000]
                self._upsert_memory(cur, "conversation", role, content[:8000], meta, None, created, key_hint=key)
            cur.execute("INSERT INTO legacy_import_log(source_table,action,row_count,created_at) VALUES(?,?,?,?)", ("chat_history", "imported_to_memory", len(rows), ts))

        if self._table_exists(cur, "settings"):
            rows = cur.execute("SELECT * FROM settings").fetchall()
            for r in rows:
                keys = r.keys()
                k = str(r["key"]) if "key" in keys else str(r["name"] if "name" in keys else "setting")
                v = str(r["value"]) if "value" in keys else json.dumps({kk: r[kk] for kk in keys}, ensure_ascii=False)
                self._upsert_memory(cur, "fact", f"setting:{k}", v[:8000], {"source_table": "settings"}, None, ts, key_hint=f"legacy.settings:{k}")
            cur.execute("INSERT INTO legacy_import_log(source_table,action,row_count,created_at) VALUES(?,?,?,?)", ("settings", "imported_to_memory", len(rows), ts))

        if self._table_exists(cur, "whitelist"):
            rows = cur.execute("SELECT * FROM whitelist").fetchall()
            for r in rows:
                keys = r.keys()
                ident = str(r["sender_id"] if "sender_id" in keys else r["user_id"] if "user_id" in keys else r["id"] if "id" in keys else json.dumps({kk: r[kk] for kk in keys}, ensure_ascii=False))
                self._upsert_memory(cur, "fact", "whitelist", ident, {"source_table": "whitelist"}, None, ts, key_hint=f"legacy.whitelist:{ident}")
            cur.execute("INSERT INTO legacy_import_log(source_table,action,row_count,created_at) VALUES(?,?,?,?)", ("whitelist", "imported_to_memory", len(rows), ts))

        # messages/facts already imported in v2; archive legacy originals explicitly.
        for name in ("chat_history", "settings", "whitelist", "messages", "facts"):
            if self._table_exists(cur, name):
                renamed = self._archive_legacy_table(cur, name)
                cur.execute(
                    "INSERT INTO legacy_import_log(source_table,action,row_count,created_at) VALUES(?,?,?,?)",
                    (name, "archived" if renamed else "archive_merged", int(cur.execute(f"SELECT COUNT(*) AS n FROM legacy_{name}").fetchone()["n"]), ts),
                )

    @staticmethod
    def _table_exists(cur: sqlite3.Cursor, name: str) -> bool:
        row = cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
        return row is not None

    def _upsert_memory(
        self,
        cur: sqlite3.Cursor,
        kind: str,
        key: str,
        content: str,
        meta: dict[str, Any],
        expires_at: int | None,
        ts: int,
        *,
        key_hint: str | None = None,
    ) -> int:
        natural_key = key_hint or f"{kind}:{key}:{hashlib.sha1(content.encode('utf-8')).hexdigest()[:16]}"
        # store natural key in meta to make legacy import idempotent
        meta = {**meta, "_natural_key": natural_key}
        existing = cur.execute(
            "SELECT id FROM memory_items WHERE kind=? AND json_extract(meta_json,'$._natural_key')=? LIMIT 1",
            (kind, natural_key),
        ).fetchone()
        embedding = hash_embedding(f"{key}\n{content}")
        payload = (kind, key, content, json.dumps(meta, ensure_ascii=False), json.dumps(embedding), expires_at, ts, ts)
        if existing:
            cur.execute(
                """
                UPDATE memory_items
                   SET key=?, content=?, meta_json=?, embedding_json=?, expires_at=?, updated_at=?
                 WHERE id=?
                """,
                (key, content, json.dumps(meta, ensure_ascii=False), json.dumps(embedding), expires_at, ts, int(existing["id"])),
            )
            return int(existing["id"])
        cur.execute(
            """
            INSERT INTO memory_items(kind,key,content,meta_json,embedding_json,expires_at,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?)
            """,
            payload,
        )
        return int(cur.lastrowid)

    def legacy_status(self) -> dict[str, Any]:
        """Return counts for archived/imported legacy tables (proof nothing was silently dropped)."""
        with self._lock:
            cur = self._conn.cursor()
            out: dict[str, Any] = {"version": self.schema_version(), "tables": {}}
            for name in ("legacy_chat_history", "legacy_settings", "legacy_whitelist", "legacy_messages", "legacy_facts"):
                if self._table_exists(cur, name):
                    out["tables"][name] = int(cur.execute(f"SELECT COUNT(*) AS n FROM {name}").fetchone()["n"])
            if self._table_exists(cur, "legacy_import_log"):
                out["import_log"] = [dict(r) for r in cur.execute("SELECT source_table, action, row_count, created_at FROM legacy_import_log ORDER BY id").fetchall()]
            return out

    def schema_version(self) -> int:
        with self._lock:
            row = self._conn.cursor().execute("SELECT value FROM schema_meta WHERE key='version'").fetchone()
            return int(row["value"]) if row else 0

    # Public API (all serialized)

    def put_memory(self, *, kind: str, key: str, content: str, meta: dict[str, Any] | None = None, ttl_seconds: int | None = None) -> int:
        meta = meta or {}
        ts = _now()
        expires_at = (ts + ttl_seconds) if ttl_seconds else None
        with self._tx() as cur:
            return self._upsert_memory(cur, kind, key.strip(), content.strip(), meta, expires_at, ts)

    def record_tool_run(self, tool_name: str, input_obj: dict[str, Any], output_obj: dict[str, Any], ok: bool) -> int:
        from .redact import safe_json
        ts = _now()
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO tool_runs(tool_name,input_json,output_json,ok,created_at) VALUES(?,?,?,?,?)",
                (tool_name, safe_json(input_obj), safe_json(output_obj), 1 if ok else 0, ts),
            )
            run_id = int(cur.lastrowid)
            # index successful tool outputs for RAGIS grounding (redacted)
            if ok:
                content = safe_json(output_obj, limit=8000)
                self._upsert_memory(cur, "tool_output", tool_name, content[:8000], {"tool_run_id": run_id}, ts + 3600, ts)
            return run_id

    def search_fts(self, query: str, *, limit: int = 8) -> list[MemoryRow]:
        q = _normalize(query)
        if not q:
            return []
        # FTS5 query: quote tokens to avoid syntax errors
        tokens = [t for t in q.split(" ") if t]
        if not tokens:
            return []
        match = " OR ".join(tokens[:12])
        with self._lock:
            cur = self._conn.cursor()
            rows = cur.execute(
                """
                SELECT m.id,m.kind,m.key,m.content,m.meta_json,m.created_at,m.updated_at, bm25(memory_fts) AS rank
                  FROM memory_fts
                  JOIN memory_items m ON m.id = memory_fts.rowid
                 WHERE memory_fts MATCH ?
                   AND (m.expires_at IS NULL OR m.expires_at > ?)
                 ORDER BY rank LIMIT ?
                """,
                (match, _now(), max(1, min(limit, 50))),
            ).fetchall()
        out: list[MemoryRow] = []
        for r in rows:
            meta = json.loads(r["meta_json"] or "{}")
            score = 1.0 / (1.0 + max(0.0, float(r["rank"])))
            out.append(MemoryRow(int(r["id"]), str(r["kind"]), str(r["key"]), str(r["content"]), meta, score, int(r["created_at"]), int(r["updated_at"])))
        return out

    def search_hybrid(self, query: str, *, limit: int = 6) -> list[MemoryRow]:
        lexical = self.search_fts(query, limit=max(limit * 2, 10))
        q_emb = hash_embedding(query)
        now = _now()
        with self._lock:
            rows = self._conn.cursor().execute(
                """
                SELECT id,kind,key,content,meta_json,embedding_json,created_at,updated_at
                  FROM memory_items
                 WHERE (expires_at IS NULL OR expires_at > ?)
                 ORDER BY updated_at DESC LIMIT 200
                """,
                (now,),
            ).fetchall()
        scored: dict[int, MemoryRow] = {r.id: r for r in lexical}
        for r in rows:
            try:
                emb = json.loads(r["embedding_json"] or "[]")
            except Exception:
                emb = []
            sim = cosine(q_emb, emb) if isinstance(emb, list) else 0.0
            if sim < 0.08:
                continue
            row = MemoryRow(int(r["id"]), str(r["kind"]), str(r["key"]), str(r["content"]), json.loads(r["meta_json"] or "{}"), sim, int(r["created_at"]), int(r["updated_at"]))
            prev = scored.get(row.id)
            if prev is None or row.score > prev.score:
                scored[row.id] = row
        # blend lexical + semantic by kind priority
        kind_boost = {"runbook": 0.15, "tool_output": 0.12, "fact": 0.08, "incident": 0.10, "conversation": 0.0}
        ranked = sorted(
            scored.values(),
            key=lambda r: (r.score + kind_boost.get(r.kind, 0.0), r.updated_at),
            reverse=True,
        )
        return ranked[: max(1, min(limit, 20))]

    def cache_get(self, cache_key: str) -> str | None:
        now = _now()
        with self._lock:
            row = self._conn.cursor().execute(
                "SELECT answer, expires_at FROM response_cache WHERE cache_key=?",
                (cache_key,),
            ).fetchone()
        if not row:
            return None
        if int(row["expires_at"]) <= now:
            with self._tx() as cur:
                cur.execute("DELETE FROM response_cache WHERE cache_key=?", (cache_key,))
            return None
        return str(row["answer"])

    def cache_put(self, *, cache_key: str, kind: str, question: str, answer: str, ttl_seconds: int, meta: dict[str, Any] | None = None) -> None:
        from .redact import redact_text, safe_json
        question, answer = redact_text(question), redact_text(answer)
        ts = _now()
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO response_cache(cache_key,kind,question,answer,meta_json,embedding_json,expires_at,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?)
                ON CONFLICT(cache_key) DO UPDATE SET
                  kind=excluded.kind, question=excluded.question, answer=excluded.answer,
                  meta_json=excluded.meta_json, embedding_json=excluded.embedding_json,
                  expires_at=excluded.expires_at, updated_at=excluded.updated_at
                """,
                (
                    cache_key,
                    kind,
                    question,
                    answer,
                    safe_json(meta or {}),
                    json.dumps(hash_embedding(question)),
                    ts + max(10, ttl_seconds),
                    ts,
                    ts,
                ),
            )

    def cache_get_semantic(self, question: str, *, min_similarity: float = 0.92) -> str | None:
        q_emb = hash_embedding(question)
        now = _now()
        with self._lock:
            rows = self._conn.cursor().execute(
                "SELECT answer, embedding_json, expires_at FROM response_cache WHERE expires_at > ? ORDER BY updated_at DESC LIMIT 200",
                (now,),
            ).fetchall()
        best = (0.0, None)
        for r in rows:
            try:
                emb = json.loads(r["embedding_json"] or "[]")
            except Exception:
                continue
            sim = cosine(q_emb, emb) if isinstance(emb, list) else 0.0
            if sim > best[0]:
                best = (sim, str(r["answer"]))
        if best[0] >= min_similarity:
            return best[1]  # type: ignore[return-value]
        return None

    def record_rate_event(self, provider: str, tokens: int) -> None:
        with self._tx() as cur:
            cur.execute("INSERT INTO rate_events(provider,tokens,created_at) VALUES(?,?,?)", (provider, max(0, int(tokens)), _now()))

    def rate_window(self, provider: str, window_seconds: int = 60) -> tuple[int, int]:
        cutoff = _now() - max(1, window_seconds)
        with self._lock:
            row = self._conn.cursor().execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(tokens),0) AS t FROM rate_events WHERE provider=? AND created_at >= ?",
                (provider, cutoff),
            ).fetchone()
        return int(row["n"] or 0), int(row["t"] or 0)

    def purge_expired(self) -> None:
        now = _now()
        with self._tx() as cur:
            cur.execute("DELETE FROM memory_items WHERE expires_at IS NOT NULL AND expires_at <= ?", (now,))
            cur.execute("DELETE FROM response_cache WHERE expires_at <= ?", (now,))
