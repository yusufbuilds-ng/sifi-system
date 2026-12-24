from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any

from .db import tenant_conn

logger = logging.getLogger("sifi.python_core.host_inventory")

HOST_FIELDS = (
    "id", "host_uid", "hostname", "os_name", "os_version", "agent_version",
    "probe_json", "last_heartbeat_at", "last_probe_at", "enrolled_at",
)

ENROLL_HINT = (
    "No host is enrolled to this workspace yet. "
    "Enroll a server with `sudo sifi-aws-agent enroll --server <NODE_BFF_ORIGIN> --token <ENROLLMENT_TOKEN>` "
    "and its host inventory will appear here."
)


def _as_text(value: Any, limit: int = 200) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _as_list(value: Any, limit: int = 30) -> list[str]:
    if not isinstance(value, list):
        return []
    return [_as_text(v, 120) for v in value[:limit] if isinstance(v, (str, int, float)) and _as_text(v, 120)]


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def _fmt_time(value: Any) -> str:
    text = _as_text(value, 64)
    if not text:
        return "unknown"
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, TypeError):
        return text


def load_host_inventory(tenant_id: str) -> list[dict[str, Any]]:
    try:
        with tenant_conn(tenant_id) as conn:
            with conn.cursor() as cur:
                columns = ", ".join(HOST_FIELDS)
                cur.execute(
                    f"""SELECT {columns} FROM public.tenant_hosts
                        WHERE tenant_id = %s::uuid AND revoked_at IS NULL
                        ORDER BY last_probe_at DESC NULLS LAST, created_at DESC
                        LIMIT 20""",
                    (tenant_id,),
                )
                rows = cur.fetchall()
        return [dict(zip(HOST_FIELDS, row)) for row in rows]
    except Exception as exc:
        logger.warning("host_inventory_load_failed tenant=%s err=%s", tenant_id, _as_text(exc, 200))
        return []


def _probe_section(probe: Any, key: str) -> dict[str, Any]:
    return probe.get(key, {}) if isinstance(probe, dict) and isinstance(probe.get(key), dict) else {}


def summarize_host(host: dict[str, Any]) -> dict[str, Any]:
    probe = host.get("probe_json") if isinstance(host.get("probe_json"), dict) else {}
    os_info = _probe_section(probe, "os")
    systemd = _probe_section(probe, "systemd")
    docker = _probe_section(probe, "docker")
    allowlisted = systemd.get("allowlisted_units")
    unit_states = (
        [
            f"{_as_text(u.get('unit'), 80)}:{_as_text(u.get('active'), 32)}"
            for u in allowlisted[:20]
            if isinstance(u, dict)
        ]
        if isinstance(allowlisted, list)
        else []
    )
    return {
        "hostname": _as_text(host.get("hostname"), 120) or "unknown",
        "os": {
            "name": _as_text(os_info.get("pretty_name") or os_info.get("name") or host.get("os_name"), 120) or "unknown",
            "id": _as_text(os_info.get("id"), 60) or "unknown",
            "id_like": _as_text(os_info.get("id_like"), 80),
            "version_id": _as_text(os_info.get("version_id") or host.get("os_version"), 80) or "unknown",
            "arch": _as_text(os_info.get("arch"), 40),
            "kernel": _as_text(os_info.get("kernel"), 80),
        },
        "init": _as_text(probe.get("init"), 60) or "unknown",
        "pkg_manager": _as_text(probe.get("pkg_manager"), 60) or "unknown",
        "running_units": _as_list(systemd.get("running_units")),
        "failed_units": _as_list(systemd.get("failed_units")),
        "allowlisted_units": unit_states,
        "docker": {
            "socket_present": _as_bool(docker.get("socket_present")),
            "socket_accessible": _as_bool(docker.get("docker_socket_accessible")),
            "containers": _as_list(docker.get("containers")),
        },
        "agent_version": _as_text(host.get("agent_version"), 40),
        "last_probe_at": _fmt_time(host.get("last_probe_at")),
        "last_heartbeat_at": _fmt_time(host.get("last_heartbeat_at")),
        "enrolled_at": _fmt_time(host.get("enrolled_at")),
    }


def summarize_host_inventory(hosts: list[dict[str, Any]]) -> dict[str, Any]:
    return {"enrolled_hosts": len(hosts), "hosts": [summarize_host(h) for h in hosts]}


def host_inventory_context(hosts: list[dict[str, Any]], limit: int = 1800) -> str:
    summary = summarize_host_inventory(hosts)
    if not summary["hosts"]:
        return "Host inventory: no host enrolled to this tenant. Do not claim any server OS, services, or containers."
    text = f"Host inventory (tenant-scoped, {summary['enrolled_hosts']} enrolled): " + repr(summary["hosts"][:5])
    return text[:limit]


_HOST_CONTEXT_RE = re.compile(
    r"\b(server|host|hosts|machine|node|vm|instance|operating system|distro|distribution|kernel|"
    r"docker|containers?|systemd|systemctl|package manager|probe|heartbeat|inventory|enrolled|agent|"
    r"running services?|running units?)\b",
    re.I,
)
_OS_RE = re.compile(r"\b(os|operating system|distro|distribution|linux|kernel|uname)\b", re.I)
_SERVICE_RE = re.compile(r"\b(service|services|unit|units|systemd|init|running)\b", re.I)
_CONTAINER_RE = re.compile(r"\b(container|containers|docker|docker socket)\b", re.I)
_PKG_RE = re.compile(r"\b(package manager|apt|dnf|yum|apk|pacman)\b", re.I)
_PROBE_RE = re.compile(r"\b(last probe|probe time|last seen|heartbeat|when .{0,20}probed)\b", re.I)
_HOST_RE = re.compile(r"\b(host|server|inventory|enrolled|machine)\b", re.I)


def is_host_question(text: str) -> bool:
    q = _as_text(text, 1000)
    if not q:
        return False
    return bool(_HOST_CONTEXT_RE.search(q))


def answer_host_question(text: str, hosts: list[dict[str, Any]]) -> str | None:
    q = _as_text(text, 1000)
    if not is_host_question(q):
        return None
    if not hosts:
        return ENROLL_HINT
    items = [summarize_host(h) for h in hosts]
    primary = items[0]
    os_info = primary["os"]
    name = primary["hostname"]
    os_label = f"{os_info['name']} {os_info['version_id']}".strip()

    if _OS_RE.search(q):
        parts = [f"Enrolled host `{name}` is running {os_label} (id={os_info['id']}, arch={os_info['arch'] or 'unknown'}, kernel={os_info['kernel'] or 'unknown'})."]
        if os_info["id_like"]:
            parts.append(f"OS family: {os_info['id_like']}.")
        parts.append(f"Last probe: {primary['last_probe_at']}.")
        return " ".join(parts)

    if _PROBE_RE.search(q):
        return (
            f"Last probe for `{name}`: {primary['last_probe_at']}; "
            f"last heartbeat: {primary['last_heartbeat_at']}; "
            f"enrolled: {primary['enrolled_at']}."
        )

    if _CONTAINER_RE.search(q):
        docker = primary["docker"]
        present = "present" if docker["socket_present"] is True else "absent" if docker["socket_present"] is False else "unknown"
        accessible = "accessible" if docker["socket_accessible"] is True else "not accessible" if docker["socket_accessible"] is False else "unknown"
        containers = ", ".join(docker["containers"]) if docker["containers"] else "no running containers reported"
        return f"Docker socket on `{name}` is {present} and {accessible}; reported running containers: {containers}. Last probe: {primary['last_probe_at']}."

    if _PKG_RE.search(q):
        return f"Package manager reported on `{name}`: {primary['pkg_manager']} (init: {primary['init']}). Last probe: {primary['last_probe_at']}."

    if _SERVICE_RE.search(q):
        running = ", ".join(primary["running_units"]) if primary["running_units"] else "none reported"
        failed = ", ".join(primary["failed_units"]) if primary["failed_units"] else "none"
        return f"Allowlisted running services on `{name}`: {running}. Failed: {failed}. Last probe: {primary['last_probe_at']}."

    lines = [f"Enrolled hosts ({len(items)}):"]
    for item in items[:5]:
        lines.append(
            f"- `{item['hostname']}`: {os_label}, init={item['init']}, pkg={item['pkg_manager']}, "
            f"docker_socket={item['docker']['socket_accessible']}, last_probe={item['last_probe_at']}"
        )
    return "\n".join(lines)
