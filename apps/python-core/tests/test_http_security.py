import asyncio
import json
import unittest

from app.http_security import SecurityHeadersMiddleware, install_http_security


class _DummyApp:
    def __init__(self, *, explode: bool = False) -> None:
        self.explode = explode

    async def __call__(self, scope, receive, send):
        if self.explode:
            raise RuntimeError("secret /etc/sifi-agent/agent.env password=postgres://user:pass@db:5432/prod")
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"server", b"uvicorn"),
                    (b"x-powered-by", b"Python/3.12"),
                    (b"content-type", b"application/json"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b'{"ok":true}'})


class HttpSecurityTests(unittest.TestCase):
    def test_security_headers_strip_framework_details(self):
        sent = []

        async def send(message):
            sent.append(message)

        asyncio.run(SecurityHeadersMiddleware(_DummyApp())({"type": "http", "state": {}}, None, send))
        start = sent[0]
        headers = dict(start["headers"])
        self.assertEqual(start["status"], 200)
        self.assertNotIn(b"x-powered-by", headers)
        self.assertEqual(headers[b"server"], b"Sifi")
        self.assertEqual(headers[b"x-content-type-options"], b"nosniff")
        self.assertEqual(headers[b"x-frame-options"], b"DENY")
        self.assertEqual(headers[b"referrer-policy"], b"strict-origin-when-cross-origin")
        self.assertEqual(headers[b"cache-control"], b"no-store")
        self.assertRegex(headers[b"x-request-id"], rb"^[a-f0-9]{16}$")

    def test_unhandled_exception_returns_opaque_error(self):
        sent = []

        async def send(message):
            sent.append(message)

        asyncio.run(SecurityHeadersMiddleware(_DummyApp(explode=True))({"type": "http", "state": {}}, None, send))
        start = sent[0]
        headers = dict(start["headers"])
        body = json.loads(sent[1]["body"].decode("utf-8"))
        self.assertEqual(start["status"], 500)
        self.assertEqual(body["error"], "internal_error")
        self.assertEqual(body["request_id"], headers[b"x-request-id"].decode("ascii"))
        text = json.dumps(body)
        self.assertNotIn("/etc/sifi-agent", text)
        self.assertNotIn("postgres://", text)
        self.assertNotIn("password=", text)
        self.assertNotIn("Traceback", text)

    def test_install_http_security_registers_middleware(self):
        registered = []

        class _App:
            def add_middleware(self, middleware):
                registered.append(middleware)

        app = _App()
        install_http_security(app)
        self.assertEqual(registered, [SecurityHeadersMiddleware])


if __name__ == "__main__":
    unittest.main()
