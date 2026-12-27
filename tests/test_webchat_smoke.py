import json
import os
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection

from sifi.autonomous import AutonomousRunner
from sifi.bot import SifiBot
from sifi.config import Config
from sifi.ragis import RAGIS
from sifi.router import DeterministicRouter
from sifi.storage import BrainStore
from sifi.transport_webchat import WebChatAdapter, make_server


class CountingProvider:
    def __init__(self):
        self.calls = 0
        self.config = type("C", (), {"name": "fake"})()

    def generate(self, *, system: str, user: str, max_tokens: int, temperature: float):
        self.calls += 1
        return type("R", (), {"text": "should not be used", "prompt_tokens": 1, "completion_tokens": 1})()


class WebChatSmokeTests(unittest.TestCase):
    def _start_server(self, adapter):
        server = make_server(host="127.0.0.1", port=0, adapter=adapter)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        port = server.server_address[1]
        return server, t, port

    def test_fast_path_plain_text_zero_provider_calls(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Config(brain_db_path=os.path.join(td, "brain.db"), allowed_sender_ids=frozenset({"webchat"}))
            bot_calls = {"count": 0}

            def bot_factory():
                bot_calls["count"] += 1
                # If called, provide a bot with a counting provider to detect provider usage.
                bot = SifiBot.__new__(SifiBot)
                bot.config = cfg
                bot.store = BrainStore(cfg.brain_db_path)
                bot.router = DeterministicRouter()
                bot.ragis = RAGIS(bot.store)
                from sifi.thinking import ThinkingEngine
                bot.thinking = ThinkingEngine(cfg, bot.store, bot.router, bot.ragis)
                bot._counter = CountingProvider()
                bot.thinking.providers = [bot._counter]
                bot.thinking._provider_chain = lambda prompt_text: [bot._counter]  # type: ignore[assignment]
                return bot

            adapter = WebChatAdapter(bot_factory=bot_factory, router=DeterministicRouter(), config=cfg)
            server, _t, port = self._start_server(adapter)
            try:
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                body = json.dumps({"sender_id": "webchat", "message": "ping"})
                conn.request("POST", "/chat", body=body, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertTrue(data["ok"])
                self.assertEqual(data["answer"], "pong")
                self.assertNotIn("\\n", data["answer"])
                self.assertNotIn("\n", data["answer"])
                self.assertNotIn("**", data["answer"])
                # fast path: bot factory not used, so no provider calls possible
                self.assertEqual(bot_calls["count"], 0)
                conn.close()
            finally:
                server.shutdown()
                server.server_close()
                adapter.close()

    def test_grounded_fallback_chat_turn_uses_ragis_store(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Config(brain_db_path=os.path.join(td, "brain.db"))
            # seed verified context so RAGIS has something grounded
            store = BrainStore(cfg.brain_db_path)
            store.put_memory(kind="runbook", key="host.status", content="Host status endpoint returns cpu and memory.", meta={"source": "test"}, ttl_seconds=3600)
            store.close()

            bot = SifiBot.__new__(SifiBot)
            bot.config = cfg
            bot.store = BrainStore(cfg.brain_db_path)
            bot.router = DeterministicRouter()
            bot.ragis = RAGIS(bot.store)
            from sifi.thinking import ThinkingEngine
            bot.thinking = ThinkingEngine(cfg, bot.store, bot.router, bot.ragis)
            # no providers => deterministic fallback path, but still goes through ThinkingEngine+RAGIS+BrainStore
            bot.thinking.providers = []
            bot.thinking._provider_chain = lambda prompt_text: []  # type: ignore[assignment]

            adapter = WebChatAdapter(bot_factory=lambda: bot, router=DeterministicRouter(), config=cfg)
            server, _t, port = self._start_server(adapter)
            try:
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                body = json.dumps({"sender_id": "webchat", "message": "what is the host status endpoint?"})
                conn.request("POST", "/chat", body=body, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200)
                self.assertTrue(data["ok"])
                self.assertIsInstance(data["answer"], str)
                self.assertTrue(data["answer"])
                # should be delegated (non-fast) and use fallback route/providerless result
                self.assertNotEqual(data.get("route"), "exact")
                # answer is plain text
                self.assertNotIn("```", data["answer"])
                conn.close()
            finally:
                server.shutdown()
                server.server_close()
                # bot/store owned by test
                try:
                    bot.close()
                except Exception:
                    pass

    def test_blocked_destructive_step(self):
        with tempfile.TemporaryDirectory() as td:
            runner = AutonomousRunner()
            runner.config = Config(brain_db_path=os.path.join(td, "brain.db"), allow_destructive=True)
            runner.store = BrainStore(runner.config.brain_db_path)
            runner.router = DeterministicRouter()
            runner.ragis = RAGIS(runner.store)
            runner.thinking.plan_json = lambda goal, context="": {
                "goal": goal,
                "risk": "high",
                "steps": [{"id": "s1", "tool": "host.status", "args": {}, "why": "x", "destructive": True}],
                "done_when": "x",
            }
            runner.thinking.verify_json = lambda goal, plan, obs: {"status": "blocked", "reason": "blocked", "safe_next_action": None}
            called = {"tool": 0}
            runner.tools.run = lambda *a, **k: called.__setitem__("tool", called["tool"] + 1) or (_ for _ in ()).throw(AssertionError("should not run"))
            try:
                report = runner.run("restart production host now", confirmed_destructive=False)
                self.assertEqual(called["tool"], 0)
                self.assertTrue(report.observations)
                self.assertEqual(report.observations[0]["error"], "confirmation_required")
            finally:
                runner.close()


if __name__ == "__main__":
    unittest.main()
