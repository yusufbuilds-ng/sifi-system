from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from ..config import Config
from .base import ToolResult, ToolSpec, err, ok


class HostClientError(RuntimeError):
    def __init__(self, code: str, message: str, *, status: int | None = None, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.retryable = retryable


class HostClient:
    """Authenticated host client. Python-only transport (no shell/script generation)."""

    def __init__(self, config: Config):
        self.base_url = config.host_base_url.rstrip("/")
        self.token = config.host_token
        self.client_id = config.host_client_id
        self.timeout = config.budgets.request_timeout_seconds
        self.allowed_actions = set(config.allowed_host_actions)

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.base_url:
            raise HostClientError("missing_host_base_url", "host base URL is required")
        if not self.token or not self.token.strip():
            raise HostClientError("missing_host_token", "host auth token is required")
        from urllib.parse import urlsplit
        target = urlsplit(self.base_url)
        if target.scheme != "https" and not (target.scheme == "http" and target.hostname in {"127.0.0.1", "::1", "localhost"}):
            raise HostClientError("insecure_host_url", "HTTPS required")
        url = f"{self.base_url}{path}"
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Accept", "application/json")
        req.add_header("Authorization", f"Bearer {self.token.strip()}")
        req.add_header("X-Sifi-Client", self.client_id)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                status = getattr(resp, "status", 200)
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            status = int(getattr(e, "code", 0) or 0)
            if status == 429:
                raise HostClientError("host_rate_limited", "host rate limited", status=status, retryable=True) from e
            if 500 <= status <= 599:
                raise HostClientError("host_server_error", f"host server error ({status})", status=status, retryable=True) from e
            if status in {401, 403}:
                raise HostClientError("host_auth_error", f"host auth error ({status})", status=status, retryable=False) from e
            raise HostClientError("host_http_error", f"host http error ({status})", status=status, retryable=False) from e
        except urllib.error.URLError as e:
            raise HostClientError("host_network_error", str(e.reason)[:200], retryable=True) from e
        except Exception as e:
            raise HostClientError("host_request_failed", str(e)[:200], retryable=False) from e
        try:
            obj = json.loads(raw) if raw else {}
        except Exception as e:
            raise HostClientError("host_invalid_json", "host returned invalid JSON", status=status, retryable=False) from e
        if not isinstance(obj, dict):
            raise HostClientError("host_invalid_response", "host returned non-object JSON", status=status, retryable=False)
        return obj

    def get_status(self) -> dict[str, Any]:
        return self._request("GET", "/api/host/status")

    def get_probe(self) -> dict[str, Any]:
        return self._request("GET", "/api/host/probe")

    def get_services(self) -> dict[str, Any]:
        return self._request("GET", "/api/host/services")

    def run_action(self, action: str, args: dict[str, Any]) -> dict[str, Any]:
        action = (action or "").strip().lower()
        if action not in self.allowed_actions:
            raise RuntimeError("host_action_not_allowed")
        return self._request("POST", f"/api/host/actions/{action}", {"args": args})


def _run_client(tool: str, fn):
    try:
        return ok(tool, fn())
    except HostClientError as e:
        return err(tool, e.code, e.message)
    except Exception as e:
        return err(tool, "host_request_failed", str(e)[:300])


class HostStatusTool:
    spec = ToolSpec(name="host.status", description="Read host status from authenticated host API.", schema={"type": "object", "properties": {}})

    def __init__(self, client: HostClient):
        self.client = client

    def run(self, args: dict[str, Any], *, confirmed: bool = False) -> ToolResult:
        return _run_client(self.spec.name, self.client.get_status)


class HostProbeTool:
    spec = ToolSpec(name="host.probe", description="Read host probe snapshot from authenticated host API.", schema={"type": "object", "properties": {}})

    def __init__(self, client: HostClient):
        self.client = client

    def run(self, args: dict[str, Any], *, confirmed: bool = False) -> ToolResult:
        return _run_client(self.spec.name, self.client.get_probe)


class HostServicesTool:
    spec = ToolSpec(name="host.services", description="Read allowlisted service status via host API.", schema={"type": "object", "properties": {}})

    def __init__(self, client: HostClient):
        self.client = client

    def run(self, args: dict[str, Any], *, confirmed: bool = False) -> ToolResult:
        return _run_client(self.spec.name, self.client.get_services)
