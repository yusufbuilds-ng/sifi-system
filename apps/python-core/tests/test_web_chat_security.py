import os
import sys
import types
import unittest
from unittest.mock import patch

sys.modules.setdefault("psycopg", types.SimpleNamespace(connect=None))
sys.modules.setdefault("bullmq", types.SimpleNamespace(Queue=object, Worker=object))
sys.modules.setdefault("fastapi", types.SimpleNamespace(FastAPI=object))
sys.path.insert(0, "/home/semilore/sifi/apps/python-core")

from app.agent import AgentContext  # noqa: E402
from app.guardrails import TenantIsolationError, chat_text, looks_like_pasted_code, redact_secrets, validate_inbound_payload  # noqa: E402

TENANT = "2260b103-0000-0000-0000-000000007fdd"
CHANNEL = "9062b7f1-5462-552c-b382-16e7a02d74aa"


class WebChatPayloadAndScopingTests(unittest.TestCase):
    def test_web_payload_validates_and_preserves_tenant(self):
        payload = {
            "job_id": "web-job-1",
            "tenant_id": TENANT,
            "channel_type": "web",
            "channel_connection_id": CHANNEL,
            "external_user_id": f"web:{TENANT}",
            "external_chat_id": f"web:{TENANT}",
            "text": "hello",
            "link_code": "",
        }
        validated = validate_inbound_payload(payload)
        ctx = AgentContext.from_payload(payload)
        self.assertEqual(validated["tenant_id"], TENANT)
        self.assertEqual(ctx.channel_connection_id, CHANNEL)
        self.assertEqual(ctx.external_user_id, f"web:{TENANT}")
        self.assertEqual(ctx.channel_type, "web")
        self.assertEqual(ctx.job_id, "web-job-1")

    def test_web_payload_rejects_invalid_tenant_or_connection(self):
        base = {
            "job_id": "web-job-1",
            "tenant_id": TENANT,
            "channel_type": "web",
            "channel_connection_id": CHANNEL,
            "external_chat_id": f"web:{TENANT}",
        }
        with self.assertRaises(TenantIsolationError):
            validate_inbound_payload({**base, "tenant_id": "not-a-uuid"})
        with self.assertRaises(TenantIsolationError):
            validate_inbound_payload({**base, "channel_connection_id": ""})
        with self.assertRaises(TenantIsolationError):
            validate_inbound_payload({**base, "external_chat_id": ""})
        with self.assertRaises(TenantIsolationError):
            validate_inbound_payload({**base, "channel_type": "unknown"})

    def test_redact_secrets_covers_urls_passwords_tokens(self):
        env = {"WEB_ACTION_WEBHOOK_SECRET": "hook_secret_value_12345"}
        raw = (
            "hook_secret_value_12345 postgresql://u:pw@db.internal:5432/sifi "
            "rediss://:redispass@redis.internal:6380 Authorization: Bearer abc.def-ghi "
            "password=dbpass sk_test_12345678 bot123456:AAH_botToken"
        )
        with patch.dict(os.environ, env, clear=True):
            out = redact_secrets(raw)
        for forbidden in (
            "hook_secret_value_12345",
            "pw@db.internal",
            "redispass@redis.internal",
            "abc.def-ghi",
            "dbpass",
            "sk_test_12345678",
            "AAH_botToken",
        ):
            self.assertNotIn(forbidden, out)

    def test_pasted_code_is_data_and_tool_json_detection_is_narrow(self):
        self.assertTrue(looks_like_pasted_code("sudo systemctl status nginx && echo ok"))
        self.assertTrue(looks_like_pasted_code("SELECT * FROM tenant_hosts"))
        self.assertFalse(looks_like_pasted_code("is nginx running?"))
        self.assertEqual(chat_text('{"resources":{"memory_percent":42}}'), '{"resources":{"memory_percent":42}}')
        self.assertIn("Tool data hidden", chat_text('{"action":"host.status"}'))


if __name__ == "__main__":
    unittest.main()
