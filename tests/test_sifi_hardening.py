import io
import json
import os
import tempfile
import time
import unittest
from unittest import mock
import urllib.error

from sifi.config import Config
from sifi.router import DeterministicRouter
from sifi.storage import BrainStore
from sifi.ragis import RAGIS
from sifi.thinking import ThinkingEngine
from sifi.transport_telegram import TelegramWebhookAdapter
from sifi.autonomous import AutonomousRunner
from sifi.tools.host import HostClient, HostClientError


class FakeProviderConfig:
    def __init__(self, name="fake"):
        self.name = name
        self.kind = "openai_compatible"
        self.base_url = "http://example.invalid"
        self.api_key = "x"
        self.model = "fake"
        self.timeout_seconds = 5


class CountingProvider:
    def __init__(self, response_text='{"status":"ok","answer":"ok","missing":[],"risks":[]}'):
        self.calls = 0
        self.config = FakeProviderConfig()
        self.response_text = response_text

    def generate(self, *, system: str, user: str, max_tokens: int, temperature: float):
        self.calls += 1
        return type("R", (), {"text": self.response_text, "prompt_tokens": 10, "completion_tokens": 5})()


class FastPathBypassTests(unittest.TestCase):
    def test_fast_path_bypasses_provider_and_db_model_work(self):
        db = os.path.join(tempfile.mkdtemp(), "brain.db")
        cfg = Config(brain_db_path=db, webhook_secret="fixture", allowed_sender_ids=frozenset({"123"}))
        called = {"bot": 0}

        def bot_factory():
            called["bot"] += 1
            raise AssertionError("bot should not be constructed on fast path")

        adapter = TelegramWebhookAdapter(bot_factory=bot_factory, router=DeterministicRouter(), config=cfg, membership=lambda _: "member")
        def send(text):
            return adapter.handle_webhook({"message":{"from":{"id":123},"chat":{"id":123,"type":"private"},"text":text}},
                                          headers={"x-sifi-webhook-secret":"fixture"})
        res = send("ping")
        self.assertTrue(res.ok)
        self.assertEqual(res.status, 200)
        self.assertEqual(res.text, "pong")
        self.assertEqual(called["bot"], 0)
        # literal \n stripping / plain text
        res2 = send("status")
        self.assertNotIn("\\n", res2.text)
        self.assertNotIn("\n", res2.text)
        self.assertNotIn("**", res2.text)

    def test_router_fast_response_is_plain_text(self):
        r = DeterministicRouter()
        out = r.ensure_plain_text("**Hi**\\n`code`\\n# Head")
        self.assertEqual(out, "Hi\ncode\nHead")

    def test_thinking_fast_path_makes_zero_provider_calls(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Config(brain_db_path=os.path.join(td, "brain.db"))
            store = BrainStore(cfg.brain_db_path)
            try:
                router = DeterministicRouter()
                ragis = RAGIS(store)
                engine = ThinkingEngine(cfg, store, router, ragis)
                counter = CountingProvider()
                engine.providers = [counter]
                engine._provider_chain = lambda prompt_text: [counter]  # type: ignore[assignment]
                result = engine.answer("ping")
                self.assertEqual(result.route, "fast:exact")
                self.assertEqual(result.provider, "none")
                self.assertEqual(counter.calls, 0)
                self.assertEqual(result.answer, "pong")
                self.assertNotIn("**", result.answer)
                self.assertNotIn("\\n", result.answer)
            finally:
                store.close()


class StorageRagisTests(unittest.TestCase):
    def test_fts_ttl_expiry_and_cache_scoping(self):
        with tempfile.TemporaryDirectory() as td:
            store = BrainStore(os.path.join(td, "brain.db"))
            try:
                store.put_memory(kind="runbook", key="docker", content="restart docker service safely", meta={"env": "prod"}, ttl_seconds=3600)
                store.put_memory(kind="runbook", key="db", content="check postgres replication lag", meta={"env": "prod"}, ttl_seconds=3600)
                hits = store.search_fts("docker restart", limit=5)
                self.assertTrue(any("docker" in h.content.lower() for h in hits))

                store.put_memory(kind="fact", key="temp", content="ephemeral token note", meta={}, ttl_seconds=1)
                store._conn.execute("UPDATE memory_items SET expires_at=? WHERE key='temp'", (int(time.time()) - 5,))
                store._conn.commit()
                hits2 = store.search_fts("ephemeral token", limit=10)
                self.assertFalse(any(h.key == "temp" for h in hits2))

                store.cache_put(cache_key="exact:a", kind="exact", question="status host a", answer="A", ttl_seconds=300, meta={})
                store.cache_put(cache_key="exact:b", kind="exact", question="status host b", answer="B", ttl_seconds=300, meta={})
                self.assertEqual(store.cache_get("exact:a"), "A")
                self.assertEqual(store.cache_get("exact:b"), "B")
                self.assertIsNone(store.cache_get("exact:c"))

                store.cache_put(cache_key="sem:1", kind="semantic", question="check docker container status", answer="docker ok", ttl_seconds=300, meta={})
                miss = store.cache_get_semantic("rotate tls certificate for nginx", min_similarity=0.92)
                self.assertIsNone(miss)
            finally:
                store.close()

    def test_legacy_archive_import(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "brain.db")
            import sqlite3
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE settings (key TEXT, value TEXT)")
            conn.execute("INSERT INTO settings(key,value) VALUES ('auth_mode','token')")
            conn.execute("CREATE TABLE whitelist (sender_id TEXT)")
            conn.execute("INSERT INTO whitelist(sender_id) VALUES ('123')")
            conn.execute("CREATE TABLE chat_history (id INTEGER PRIMARY KEY, role TEXT, content TEXT, created_at INTEGER)")
            conn.execute("INSERT INTO chat_history(role,content,created_at) VALUES ('user','hello', 1)")
            conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, role TEXT, content TEXT, created_at INTEGER)")
            conn.execute("INSERT INTO messages(role,content,created_at) VALUES ('assistant','hi',2)")
            conn.execute("CREATE TABLE facts (id INTEGER PRIMARY KEY, key TEXT, value TEXT, created_at INTEGER)")
            conn.execute("INSERT INTO facts(key,value,created_at) VALUES ('k','v',3)")
            conn.commit()
            conn.close()

            store = BrainStore(path)
            try:
                status = store.legacy_status()
                self.assertGreaterEqual(status["version"], 6)
                self.assertEqual(status["tables"]["legacy_settings"], 1)
                self.assertEqual(status["tables"]["legacy_whitelist"], 1)
                self.assertEqual(status["tables"]["legacy_chat_history"], 1)
                self.assertEqual(status["tables"]["legacy_messages"], 1)
                self.assertEqual(status["tables"]["legacy_facts"], 1)
                cur = store._conn.cursor()
                n_settings = cur.execute("SELECT COUNT(*) AS n FROM memory_items WHERE key LIKE 'setting:%'").fetchone()["n"]
                n_whitelist = cur.execute("SELECT COUNT(*) AS n FROM memory_items WHERE key='whitelist'").fetchone()["n"]
                self.assertGreaterEqual(n_settings, 1)
                self.assertGreaterEqual(n_whitelist, 1)
            finally:
                store.close()

    def test_tool_run_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            store = BrainStore(os.path.join(td, "brain.db"))
            try:
                store.record_tool_run("host.status", {"Authorization": "Bearer secret", "token": "abc"}, {"ok": True, "api_key": "sk-123"}, True)
                row = store._conn.cursor().execute("SELECT input_json, output_json FROM tool_runs ORDER BY id DESC LIMIT 1").fetchone()
                self.assertNotIn("secret", row["input_json"])
                self.assertNotIn("sk-123", row["output_json"])
                self.assertIn("[REDACTED]", row["input_json"])
            finally:
                store.close()


class AllowlistAndDestructiveGateTests(unittest.TestCase):
    def test_sender_allowlist_blocks_before_bot(self):
        cfg = Config(allowed_sender_ids=frozenset({"999"}))
        called = {"bot": 0}

        def bot_factory():
            called["bot"] += 1
            raise AssertionError("bot must not run for non-allowlisted sender")

        adapter = TelegramWebhookAdapter(bot_factory=bot_factory, router=DeterministicRouter(), config=cfg)
        res = adapter.handle_webhook({"sender_id": "123", "text": "check host"})
        self.assertFalse(res.ok)
        self.assertEqual(res.status, 403)
        self.assertEqual(called["bot"], 0)

    def test_destructive_gate_requires_explicit_confirmation(self):
        with tempfile.TemporaryDirectory() as td:
            runner = AutonomousRunner()
            runner.config = Config(brain_db_path=os.path.join(td, "brain.db"), allow_destructive=True)
            runner.store = BrainStore(runner.config.brain_db_path)
            runner.router = DeterministicRouter()
            runner.ragis = RAGIS(runner.store)
            runner.thinking.plan_json = lambda goal, context="": {
                "goal": goal, "risk": "high",
                "steps": [{"id": "s1", "tool": "host.status", "args": {}, "why": "x", "destructive": True}],
                "done_when": "x",
            }
            runner.thinking.verify_json = lambda goal, plan, obs: {"status": "blocked", "reason": "blocked", "safe_next_action": None}
            called = {"tool": 0}
            runner.tools.run = lambda *a, **k: called.__setitem__("tool", called["tool"] + 1)
            try:
                report = runner.run("delete something", confirmed_destructive=False)
                self.assertEqual(called["tool"], 0)
                self.assertEqual(report.observations[0]["error"], "confirmation_required")
            finally:
                runner.close()

            runner2 = AutonomousRunner()
            runner2.config = Config(brain_db_path=os.path.join(td, "brain2.db"), allow_destructive=False)
            runner2.store = BrainStore(runner2.config.brain_db_path)
            runner2.router = DeterministicRouter()
            runner2.ragis = RAGIS(runner2.store)
            runner2.thinking.plan_json = lambda goal, context="": {
                "goal": goal, "risk": "high",
                "steps": [{"id": "s1", "tool": "host.status", "args": {}, "why": "x", "destructive": True}],
                "done_when": "x",
            }
            runner2.thinking.verify_json = lambda goal, plan, obs: {"status": "blocked", "reason": "blocked", "safe_next_action": None}
            runner2.tools.run = lambda *a, **k: called.__setitem__("tool", called["tool"] + 1)
            try:
                before = called["tool"]
                report2 = runner2.run("delete something", confirmed_destructive=True)
                self.assertEqual(called["tool"], before)
                self.assertEqual(report2.observations[0]["error"], "confirmation_required")
            finally:
                runner2.close()


class MalformedJsonTests(unittest.TestCase):
    def test_malformed_plan_and_verify_json_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Config(brain_db_path=os.path.join(td, "brain.db"))
            store = BrainStore(cfg.brain_db_path)
            try:
                router = DeterministicRouter()
                ragis = RAGIS(store)
                engine = ThinkingEngine(cfg, store, router, ragis)
                bad = CountingProvider(response_text="not json at all")
                engine._provider_chain = lambda prompt_text: [bad]  # type: ignore[assignment]

                plan = engine.plan_json("check host", context="")
                self.assertIn("steps", plan)
                self.assertTrue(plan["steps"])
                self.assertIsInstance(plan["steps"][0].get("tool"), str)

                verification = engine.verify_json("check host", plan, [])
                self.assertIn(verification["status"], {"done", "retry", "blocked"})
                self.assertIsInstance(verification["reason"], str)
            finally:
                store.close()


class HostClientAuthTests(unittest.TestCase):
    def test_missing_token_rejected_before_request(self):
        cfg = Config(host_base_url="http://127.0.0.1:9", host_token="")
        client = HostClient(cfg)
        with self.assertRaises(HostClientError) as ctx:
            client.get_status()
        self.assertEqual(ctx.exception.code, "missing_host_token")

    def test_non_empty_token_required(self):
        cfg = Config(host_base_url="http://127.0.0.1:9", host_token="   ")
        client = HostClient(cfg)
        with self.assertRaises(HostClientError) as ctx:
            client.get_status()
        self.assertEqual(ctx.exception.code, "missing_host_token")

    def test_typed_errors_for_429_5xx_invalid_json(self):
        cfg = Config(host_base_url="http://127.0.0.1:9", host_token="t")
        client = HostClient(cfg)

        def raise_http(code):
            return urllib.error.HTTPError(url="http://x", code=code, msg="err", hdrs=None, fp=io.BytesIO(b"{}"))

        # 429
        with mock.patch("urllib.request.urlopen", side_effect=raise_http(429)):
            with self.assertRaises(HostClientError) as ctx:
                client._request("GET", "/api/host/status")
            self.assertEqual(ctx.exception.code, "host_rate_limited")
            self.assertTrue(ctx.exception.retryable)

        # 5xx
        with mock.patch("urllib.request.urlopen", side_effect=raise_http(503)):
            with self.assertRaises(HostClientError) as ctx:
                client._request("GET", "/api/host/status")
            self.assertEqual(ctx.exception.code, "host_server_error")
            self.assertTrue(ctx.exception.retryable)

        # invalid json
        class FakeResp:
            status = 200
            def read(self): return b"not-json"
            def __enter__(self): return self
            def __exit__(self, *a): return False
        with mock.patch("urllib.request.urlopen", return_value=FakeResp()):
            with self.assertRaises(HostClientError) as ctx:
                client._request("GET", "/api/host/status")
            self.assertEqual(ctx.exception.code, "host_invalid_json")


if __name__ == "__main__":
    unittest.main()
