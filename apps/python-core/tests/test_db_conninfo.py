import os
import sys
import types
import unittest
from unittest.mock import patch

sys.modules.setdefault("psycopg", types.SimpleNamespace(connect=None))
sys.path.insert(0, "/home/semilore/sifi/apps/python-core")

from app.db import describe_pg_target, pg_conninfo  # noqa: E402


class PgConninfoTests(unittest.TestCase):
    def test_database_url_precedence_and_sslmode_added_for_remote(self):
        env = {
            "DATABASE_URL": "postgres://u:p@db.render.internal:5432/sifi_prod",
            "SIFI_CORE_DB_USER": "ignored_user",
            "SIFI_CORE_DB_PASSWORD": "ignored_pw",
            "PG_HOST": "ignored-host",
            "POSTGRES_DB": "ignored_db",
        }
        with patch.dict(os.environ, env, clear=True):
            conninfo = pg_conninfo()
            target = describe_pg_target()
        self.assertIn("postgresql://u:p@db.render.internal:5432/sifi_prod", conninfo)
        self.assertIn("sslmode=require", conninfo)
        self.assertEqual(target["source"], "DATABASE_URL")
        self.assertEqual(target["host"], "db.render.internal")
        self.assertEqual(target["port"], "5432")
        self.assertEqual(target["dbname"], "sifi_prod")
        self.assertEqual(target["sslmode"], "require")

    def test_database_url_honors_explicit_sslmode(self):
        env = {"DATABASE_URL": "postgresql://u:p@db.example.com:5432/sifi?sslmode=verify-full"}
        with patch.dict(os.environ, env, clear=True):
            conninfo = pg_conninfo()
            target = describe_pg_target()
        self.assertIn("sslmode=verify-full", conninfo)
        self.assertNotIn("sslmode=require", conninfo)
        self.assertEqual(target["sslmode"], "verify-full")

    def test_database_url_respects_disable_mode(self):
        env = {"DATABASE_URL": "postgres://u:p@db.render.internal:5432/sifi", "PGSSLMODE": "disable"}
        with patch.dict(os.environ, env, clear=True):
            conninfo = pg_conninfo()
            target = describe_pg_target()
        self.assertNotIn("sslmode=require", conninfo)
        self.assertEqual(target["sslmode"], "disable")

    def test_database_url_local_default_no_sslmode(self):
        env = {"DATABASE_URL": "postgres://u:p@localhost:5432/sifi"}
        with patch.dict(os.environ, env, clear=True):
            conninfo = pg_conninfo()
            target = describe_pg_target()
        self.assertNotIn("sslmode=", conninfo)
        self.assertEqual(target["sslmode"], "")

    def test_fallback_env_vars_when_database_url_unset(self):
        env = {
            "PG_HOST": "pg.local",
            "PG_PORT": "55432",
            "POSTGRES_DB": "sifi_local",
            "SIFI_CORE_DB_USER": "core_user",
            "SIFI_CORE_DB_PASSWORD": "core_pw",
        }
        with patch.dict(os.environ, env, clear=True):
            conninfo = pg_conninfo()
            target = describe_pg_target()
        self.assertEqual(
            conninfo,
            "host=pg.local port=55432 dbname=sifi_local user=core_user password=core_pw connect_timeout=5",
        )
        self.assertEqual(target["source"], "env")
        self.assertEqual(target["host"], "pg.local")
        self.assertEqual(target["port"], "55432")
        self.assertEqual(target["dbname"], "sifi_local")

    def test_database_url_env_sslmode_precedence(self):
        cases = [
            ({"PGSSLMODE": "disable"}, "disable"),
            ({"DB_SSLMODE": "no-verify"}, "require"),
            ({"DB_SSL": "true"}, "require"),
            ({"DB_SSL": "false"}, "disable"),
        ]
        for extra, expected in cases:
            with self.subTest(extra=extra):
                env = {"DATABASE_URL": "postgres://u:p@db.render.internal:5432/sifi", **extra}
                with patch.dict(os.environ, env, clear=True):
                    conninfo = pg_conninfo()
                    target = describe_pg_target()
                self.assertIn(f"sslmode={expected}", conninfo)
                self.assertEqual(target["sslmode"], expected)

    def test_describe_pg_target_never_leaks_credentials(self):
        env = {
            "DATABASE_URL": "postgres://core_user:super_secret@db.render.internal:5432/sifi_prod?sslmode=require",
        }
        with patch.dict(os.environ, env, clear=True):
            target = describe_pg_target()
        serialized = str(target)
        self.assertNotIn("super_secret", serialized)
        self.assertNotIn("core_user", serialized)
        self.assertEqual(target["host"], "db.render.internal")

    def test_fallback_missing_credentials_raises(self):
        env = {"PG_HOST": "pg.local", "POSTGRES_DB": "sifi_local"}
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(RuntimeError):
                pg_conninfo()


if __name__ == "__main__":
    unittest.main()
