from __future__ import annotations

import json
import logging
import secrets
from typing import Any

from .guardrails import redact_secrets

logger = logging.getLogger("sifi.http_security")

SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"strict-origin-when-cross-origin"),
    (b"x-frame-options", b"DENY"),
    (b"server", b"Sifi"),
    (b"cache-control", b"no-store"),
]
STRIP_HEADERS = {b"server", b"x-powered-by", b"x-request-id", b"x-aspnet-version", b"x-runtime"}


class SecurityHeadersMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        request_id = secrets.token_hex(8)
        scope.setdefault("state", {})["request_id"] = request_id

        async def send_secure(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = [
                    (key, value)
                    for key, value in message.get("headers", [])
                    if key.lower() not in STRIP_HEADERS
                ]
                headers.append((b"x-request-id", request_id.encode("ascii")))
                headers.extend(SECURITY_HEADERS)
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_secure)
        except Exception as exc:
            logger.error(
                "request_error request_id=%s detail=%s",
                request_id,
                redact_secrets(str(exc))[:300],
            )
            body = json.dumps(
                {
                    "ok": False,
                    "error": "internal_error",
                    "message": "An unexpected error occurred.",
                    "request_id": request_id,
                }
            ).encode("utf-8")
            await send_secure(
                {
                    "type": "http.response.start",
                    "status": 500,
                    "headers": [(b"content-type", b"application/json")],
                }
            )
            await send_secure({"type": "http.response.body", "body": body})


def install_http_security(app: Any) -> None:
    if not hasattr(app, "add_middleware"):
        return
    app.add_middleware(SecurityHeadersMiddleware)
    try:
        from fastapi.exceptions import RequestValidationError
        from starlette.exceptions import HTTPException as StarletteHTTPException
        from starlette.responses import JSONResponse
    except ImportError:
        return

    async def http_exception_handler(request: Any, exc: Any) -> Any:
        code = (
            "not_found"
            if exc.status_code == 404
            else "method_not_allowed"
            if exc.status_code == 405
            else "request_failed"
        )
        return JSONResponse(
            {"ok": False, "error": code, "message": "Request could not be completed."},
            status_code=exc.status_code,
        )

    async def validation_exception_handler(request: Any, exc: Any) -> Any:
        return JSONResponse(
            {"ok": False, "error": "invalid_request", "message": "Invalid request."},
            status_code=400,
        )

    async def unhandled_exception_handler(request: Any, exc: Any) -> Any:
        request_id = getattr(getattr(request, "state", None), "request_id", "") or secrets.token_hex(8)
        logger.error(
            "request_error request_id=%s detail=%s",
            request_id,
            redact_secrets(str(exc))[:300],
        )
        return JSONResponse(
            {
                "ok": False,
                "error": "internal_error",
                "message": "An unexpected error occurred.",
                "request_id": request_id,
            },
            status_code=500,
        )

    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
