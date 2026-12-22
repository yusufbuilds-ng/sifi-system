import os
import sys
import types
import unittest
from unittest.mock import patch

sys.modules.setdefault("bullmq", types.SimpleNamespace(Queue=object, Worker=object))
sys.modules.setdefault("psycopg", types.SimpleNamespace(connect=None))
class _FakeFastAPI:
    def __init__(self, *a, **k): pass
    def get(self, *a, **k):
        def deco(fn): return fn
        return deco
sys.modules.setdefault("fastapi", types.SimpleNamespace(FastAPI=_FakeFastAPI))

sys.path.insert(0, "/home/semilore/sifi/apps/python-core")
from app.agent import AgentContext, run_agent  # noqa: E402
from app.guardrails import TenantIsolationError, validate_inbound_payload  # noqa: E402
from app.tool_registry import LoopBreaker  # noqa: E402


class Phase3BIsolationTests(unittest.TestCase):
    def test_missing_tenant_rejected_before_llm(self):
        calls = {"llm": 0}
        with patch("app.agent._call_llm", side_effect=lambda *a, **k: calls.__setitem__("llm", calls["llm"] + 1)):
            with self.assertRaises(TenantIsolationError):
                AgentContext.from_payload({
                    "channel_type": "discord",
                    "channel_connection_id": "11111111-1111-1111-1111-111111111111",
                    "external_user_id": "u1",
                    "external_chat_id": "c1",
                    "job_id": "j1",
                    "text": "hi",
                })
        self.assertEqual(calls["llm"], 0)

    def test_invalid_tenant_rejected(self):
        with self.assertRaises(TenantIsolationError):
            validate_inbound_payload({
                "tenant_id": "not-a-uuid",
                "channel_type": "discord",
                "channel_connection_id": "11111111-1111-1111-1111-111111111111",
                "external_user_id": "u1",
                "external_chat_id": "c1",
                "job_id": "j1",
            })

    def test_discord_context_requires_valid_tenant_and_ids(self):
        ctx = AgentContext.from_payload({
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "channel_type": "discord",
            "channel_connection_id": "11111111-1111-1111-1111-111111111111",
            "external_user_id": "u1",
            "external_chat_id": "c1",
            "job_id": "j1",
        })
        self.assertEqual(ctx.channel_type, "discord")
        self.assertEqual(ctx.tenant_id, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")

    def test_loop_breaker_stops_repeated_calls_per_run(self):
        b = LoopBreaker(max_steps=4, max_seconds=30)
        self.assertTrue(b.allow("recall_memory", '{"query":"x"}'))
        self.assertTrue(b.allow("recall_memory", '{"query":"x"}'))
        self.assertFalse(b.allow("recall_memory", '{"query":"x"}'))
        self.assertEqual(b.reason, "repeated_call")


if __name__ == "__main__":
    unittest.main()
