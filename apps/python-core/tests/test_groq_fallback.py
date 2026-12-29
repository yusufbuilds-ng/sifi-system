import asyncio
import json
import os
import sys
import types
import unittest
import urllib.error
from unittest.mock import patch

sys.modules["psycopg"] = types.SimpleNamespace(connect=None)
class _StubQueue:
    def __init__(self, *args, **kwargs):
        pass


class _StubWorker:
    def __init__(self, *args, **kwargs):
        pass


sys.modules["bullmq"] = types.SimpleNamespace(Queue=_StubQueue, Worker=_StubWorker)
class _StubFastAPI:
    def __init__(self, **kwargs):
        pass

    def get(self, path):
        return lambda fn: fn


sys.modules["fastapi"] = types.SimpleNamespace(FastAPI=_StubFastAPI)
sys.path.insert(0, "/home/semilore/sifi/apps/python-core")

from app import main as core_main  # noqa: E402
from app.agent import AgentContext, LLMProviderError, _call_llm, _llm_config  # noqa: E402

TENANT = "2260b103-0000-0000-0000-000000007fdd"
CHANNEL = "9062b7f1-5462-552c-b382-16e7a02d74aa"
JOB_ID = "web-fallback-1"
RAW_KEY = "gsk_live_should_never_be_logged_987654321"


class FakeJob:
    def __init__(self, data):
        self.id = data["job_id"]
        self.data = data


def make_payload(text="please help"):
    return {
        "job_id": JOB_ID,
        "tenant_id": TENANT,
        "channel_type": "web",
        "channel_connection_id": CHANNEL,
        "external_user_id": f"web:{TENANT}",
        "external_chat_id": f"web:{TENANT}",
        "text": text,
        "link_code": "",
    }


class TelegramMembershipTests(unittest.TestCase):
    def test_group_and_invalid_id_rejected_before_db(self):
        for sender, chat in [("123","-123"),("user","user"),("0","0")]:
            ctx = AgentContext.from_payload(dict(make_payload(), channel_type="telegram",
                external_user_id=sender, external_chat_id=chat))
            with patch.object(core_main, "tenant_conn", side_effect=AssertionError):
                self.assertIsNone(core_main.telegram_membership(ctx, TENANT))

    def test_revoked_membership_stops_queued_work(self):
        data = dict(make_payload(), channel_type="telegram", external_user_id="123",
                    external_chat_id="123", member_id=TENANT, verified_role="owner")
        with patch.object(core_main,"telegram_membership",return_value=None), \
             patch.object(core_main,"run_agent",side_effect=AssertionError):
            result = asyncio.run(core_main.handle_inbound(FakeJob(data),None))
        self.assertEqual(result, {"status":"rejected","reason":"membership"})

    def test_reassigned_id_does_not_inherit_pending_message(self):
        ctx = AgentContext.from_payload(dict(make_payload(), channel_type="telegram",
            external_user_id="123", external_chat_id="123"))
        with patch.object(core_main,"tenant_conn") as connect:
            cur = connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
            cur.fetchone.return_value = (TENANT,CHANNEL,"member")
            self.assertIsNone(core_main.telegram_membership(ctx,TENANT))
            self.assertEqual(core_main.telegram_membership(ctx,CHANNEL),"member")


def make_ctx():
    return AgentContext.from_payload(make_payload())


class GroqConfigAndFallbackTests(unittest.TestCase):
    def test_llm_config_trims_api_key(self):
        with patch.dict(os.environ, {"GROQ_API_KEY": f"  {RAW_KEY}  "}, clear=True):
            self.assertEqual(_llm_config()[2], RAW_KEY)
        with patch.dict(os.environ, {"LLM_API_KEY": f"  {RAW_KEY}  "}, clear=True):
            self.assertEqual(_llm_config()[2], RAW_KEY)

    def test_missing_key_raises_structured_llm_provider_error(self):
        policy = types.SimpleNamespace(max_output_tokens=1024)
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(LLMProviderError) as caught:
                _call_llm([{"role": "user", "content": "hi"}], policy, make_ctx())
        self.assertEqual(caught.exception.reason, "missing_key")
        self.assertNotIn("gsk_live", str(caught.exception))

    def test_http_and_timeout_failures_classify_reason(self):
        policy = types.SimpleNamespace(max_output_tokens=1024)
        cases = [
            (urllib.error.HTTPError("https://api.groq.com", 401, "Unauthorized", {}, None), "unauthorized"),
            (urllib.error.HTTPError("https://api.groq.com", 429, "Too Many Requests", {}, None), "rate_limited"),
            (TimeoutError("timed out"), "timeout"),
        ]
        with patch.dict(os.environ, {"GROQ_API_KEY": RAW_KEY, "LLM_MAX_RETRIES": "1"}, clear=True):
            for exc, expected in cases:
                with patch("urllib.request.urlopen", side_effect=exc):
                    with self.assertRaises(LLMProviderError) as caught:
                        _call_llm([{"role": "user", "content": "hi"}], policy, make_ctx())
                self.assertEqual(caught.exception.reason, expected)
                self.assertNotIn(RAW_KEY, str(caught.exception))

    def test_startup_warning_when_key_missing_and_opaque_health(self):
        warnings = []
        with patch.dict(os.environ, {"GROQ_API_KEY": "   "}, clear=True):
            with patch.object(core_main.logger, "warning", side_effect=warnings.append):
                core_main._warn_if_groq_missing()
            self.assertEqual(len(warnings), 1)
            self.assertIn("GROQ_API_KEY_MISSING", warnings[0])
            self.assertNotIn(RAW_KEY, warnings[0])
            self.assertEqual(asyncio.run(core_main.health()), {"ok": True})

        warnings.clear()
        with patch.dict(os.environ, {"GROQ_API_KEY": RAW_KEY}, clear=True):
            with patch.object(core_main.logger, "warning", side_effect=warnings.append):
                core_main._warn_if_groq_missing()
            self.assertEqual(warnings, [])
            health = asyncio.run(core_main.health())
            self.assertEqual(health, {"ok": True})
            self.assertNotIn(RAW_KEY, json.dumps(health))

    def _run_inbound_with_provider_error(self, reason):
        payload = make_payload()
        events = []
        logs = []

        def fake_claim(ctx, data):
            events.append(("claim",))
            return None

        def fake_persist_user(ctx, text, limit):
            events.append(("persist_user", text, ctx.job_id))
            return [{"role": "user", "content": text}]

        def fake_run_agent(data, history, *, context):
            events.append(("run_agent", history))
            raise LLMProviderError(reason, f"LLM request failed: {reason}")

        def fake_persist_assistant(ctx, text, *, metadata=None):
            events.append(("persist_assistant", text, metadata))

        async def fake_enqueue(out_payload, source_job_id):
            events.append(("enqueue", out_payload["text"], source_job_id))
            return True

        with patch.dict(os.environ, {"GROQ_API_KEY": RAW_KEY}, clear=True), \
             patch.object(core_main.logger, "warning", side_effect=lambda *a, **kw: logs.append(" ".join(map(str, a)))), \
             patch.object(core_main.logger, "error", side_effect=lambda *a, **kw: logs.append(" ".join(map(str, a)))), \
             patch.object(core_main, "claim_binding_from_inbound", side_effect=fake_claim), \
             patch.object(core_main, "resolve_active_channel_connection", return_value=CHANNEL), \
             patch.object(core_main, "persist_turn_and_fetch_context", side_effect=fake_persist_user), \
             patch.object(core_main, "run_agent", side_effect=fake_run_agent), \
             patch.object(core_main, "persist_assistant_turn", side_effect=fake_persist_assistant), \
             patch.object(core_main, "_enqueue_outbound", side_effect=fake_enqueue):
            result = asyncio.run(core_main.handle_inbound(FakeJob(payload), None))

        self.assertEqual([e[0] for e in events], ["claim", "persist_user", "run_agent", "persist_assistant", "enqueue"])
        self.assertEqual(events[1][1], "please help")
        assistant_text = events[3][1]
        meta = events[3][2]
        self.assertIn(JOB_ID, assistant_text)
        self.assertIn("persisted", assistant_text)
        self.assertEqual(meta["status"], "degraded")
        self.assertEqual(meta["fallback_reason"], reason)
        self.assertTrue(meta["retryable"])
        self.assertEqual(result, {"status": "degraded", "reason": reason})
        self.assertEqual(events[4][2], JOB_ID)
        self.assertTrue(all(RAW_KEY not in line for line in logs))

    def test_missing_key_persists_user_turn_then_degraded_notice(self):
        self._run_inbound_with_provider_error("missing_key")

    def test_unauthorized_provider_persists_user_turn_then_degraded_notice(self):
        self._run_inbound_with_provider_error("unauthorized")

    def test_rate_limited_provider_persists_user_turn_then_degraded_notice(self):
        self._run_inbound_with_provider_error("rate_limited")

    def test_timeout_provider_persists_user_turn_then_degraded_notice(self):
        self._run_inbound_with_provider_error("timeout")


ACTIVE_CONN = "a74e4268-d005-53ab-844f-391bf4d39954"
STALE_CONN = "b83a518b-24de-4536-a2f2-183ae626a1a9"


class ForeignKeyErrorGuardTests(unittest.TestCase):
    def _payload(self):
        payload = make_payload()
        payload["channel_connection_id"] = STALE_CONN
        return payload

    def _run(self, resolve_return, user_persist=None, warnings=None):
        seen = []
        logs = []

        def fake_claim(ctx, data):
            return None

        def fake_persist_user(ctx, text, limit):
            seen.append(("user", ctx.channel_connection_id, text))
            if user_persist:
                user_persist(ctx)
            return [{"role": "user", "content": text}]

        def fake_run_agent(data, history, *, context):
            seen.append(("agent", context.channel_connection_id))
            raise LLMProviderError("rate_limited", "LLM request failed: 429")

        def fake_persist_assistant(ctx, text, *, metadata=None):
            seen.append(("assistant", ctx.channel_connection_id, metadata))

        async def fake_enqueue(out_payload, source_job_id):
            seen.append(("enqueue", out_payload["channel_connection_id"]))
            return True

        with patch.dict(os.environ, {"GROQ_API_KEY": RAW_KEY}, clear=True), \
             patch.object(core_main.logger, "warning", side_effect=lambda *a, **kw: logs.append(" ".join(map(str, a)))), \
             patch.object(core_main.logger, "error", side_effect=lambda *a, **kw: logs.append(" ".join(map(str, a)))), \
             patch.object(core_main, "claim_binding_from_inbound", side_effect=fake_claim), \
             patch.object(core_main, "resolve_active_channel_connection", return_value=resolve_return), \
             patch.object(core_main, "persist_turn_and_fetch_context", side_effect=fake_persist_user), \
             patch.object(core_main, "run_agent", side_effect=fake_run_agent), \
             patch.object(core_main, "persist_assistant_turn", side_effect=fake_persist_assistant), \
             patch.object(core_main, "_enqueue_outbound", side_effect=fake_enqueue):
            result = asyncio.run(core_main.handle_inbound(FakeJob(self._payload()), None))
        if warnings is not None:
            warnings.extend(logs)
        return result, seen

    def test_stale_connection_rebound_and_429_degraded_persists_user_and_notice(self):
        result, seen = self._run(ACTIVE_CONN)
        self.assertEqual(result, {"status": "degraded", "reason": "rate_limited"})
        self.assertEqual([s[1] for s in seen], [ACTIVE_CONN, ACTIVE_CONN, ACTIVE_CONN, ACTIVE_CONN])
        self.assertEqual(seen[2][2]["fallback_reason"], "rate_limited")
        self.assertTrue(seen[2][2]["retryable"])

    def test_no_active_web_connection_quarantines_without_insert(self):
        warnings = []
        result, seen = self._run(None, warnings=warnings)
        self.assertEqual(result, {"status": "quarantined", "reason": "channel_connection_unavailable"})
        self.assertEqual(seen, [])
        self.assertTrue(any("inbound_terminal channel_connection_unavailable" in line for line in warnings))

    def test_fk_violation_on_persist_quarantines_terminal(self):
        class FkViolation(Exception):
            sqlstate = "23503"

        warnings = []
        result, seen = self._run(ACTIVE_CONN, user_persist=lambda ctx: (_ for _ in ()).throw(FkViolation("fk")), warnings=warnings)
        self.assertEqual(result, {"status": "quarantined", "reason": "foreign_key_violation"})
        self.assertEqual([s[0] for s in seen], ["user"])
        self.assertTrue(any("inbound_terminal foreign_key_violation" in line for line in warnings))


if __name__ == "__main__":
    unittest.main()
