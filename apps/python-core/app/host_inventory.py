from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any

from .db import tenant_conn
from .guardrails import redact_secrets

logger = logging.getLogger("sifi.python_core.host_inventory")

HOST_FIELDS = (
    "id", "host_uid", "hostname", "os_name", "os_version", "agent_version",
    "probe_json", "last_heartbeat_at", "last_probe_at", "enrolled_at",
)

ENROLL_HINT = (
    "No host is enrolled to this workspace yet. "
    "Enroll a server with `sudo sifi-agent enroll` and paste your enrollment token at the hidden prompt. "
)

_REDACT_TOKEN_RE = re.compile(r"\b(sifi_tok|sifi_host|sifi_enroll)_[A-Za-z0-9_-]+\b")


def _as_text(value: Any, limit: int = 200) -> str:
    if value is None:
        return ""
    return redact_secrets(_REDACT_TOKEN_RE.sub("<redacted>", str(value).strip()), limit=limit)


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


def _fmt_uptime(value: Any) -> str:
    if type(value) is not int or value < 0:
        return "unknown"
    days, rem = divmod(value, 86400)
    hours, minutes = rem // 3600, (rem % 3600) // 60
    return " ".join(part for part in (f"{days}d" if days else "", f"{hours}h" if hours else "", f"{minutes}m" if minutes else "") if part) or "0m"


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
    security = _probe_section(probe, "security")
    healing = security.get("self_healing")
    healing = healing if isinstance(healing, dict) else {}
    findings_raw = security.get("findings")
    findings = (
        [
            {
                "id": _as_text(f.get("id"), 80),
                "category": _as_text(f.get("category"), 40),
                "severity": _as_text(f.get("severity"), 20) or "info",
                "title": _as_text(f.get("title"), 180),
                "evidence": _as_list(f.get("evidence"), 4),
                "remediation": _as_text(f.get("remediation"), 240),
                "remediation_status": _as_text(f.get("remediation_status"), 40) or "manual",
            }
            for f in findings_raw[:10]
            if isinstance(f, dict)
        ]
        if isinstance(findings_raw, list)
        else []
    )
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
        "security": {
            "posture": _as_text(security.get("posture"), 20) or "unknown",
            "firewall": _as_text(security.get("firewall"), 20) or "unknown",
            "listeners": _as_list(security.get("listeners"), 20),
            "package_versions": _as_list(security.get("package_versions"), 10),
            "findings": findings,
            "self_healing": {
                "enabled": healing.get("enabled") is True,
                "mode": _as_text(healing.get("mode"), 40) or "observe_only",
                "breach_gate": _as_text(healing.get("breach_gate"), 60),
                "actions": _as_list(healing.get("actions"), 6),
            },
        },
        "agent_version": _as_text(host.get("agent_version"), 40),
        "last_probe_at": _fmt_time(host.get("last_probe_at")),
        "last_heartbeat_at": _fmt_time(host.get("last_heartbeat_at")),
        "enrolled_at": _fmt_time(host.get("enrolled_at")),
        "resources": {
            "uptime_seconds": probe.get("resources", {}).get("uptime_seconds") if isinstance(probe.get("resources"), dict) else None,
            "memory_percent": probe.get("resources", {}).get("memory_percent") if isinstance(probe.get("resources"), dict) else None,
            "disk_percent": probe.get("resources", {}).get("disk_percent") if isinstance(probe.get("resources"), dict) else None,
            "load_per_cpu": probe.get("resources", {}).get("load_per_cpu") if isinstance(probe.get("resources"), dict) else None,
        },
    }


def summarize_host_inventory(hosts: list[dict[str, Any]]) -> dict[str, Any]:
    return {"enrolled_hosts": len(hosts), "hosts": [summarize_host(h) for h in hosts]}


def host_inventory_context(hosts: list[dict[str, Any]], limit: int = 1800) -> str:
    summary = summarize_host_inventory(hosts)
    if not summary["hosts"]:
        return "Host inventory: no host enrolled to this tenant. Do not claim any server OS, services, or containers."
    # No raw evidence, listener addresses, identifiers or remediation commands.
    facts = [{"hostname": h["hostname"], "os": h["os"]["name"],
              "failed": len(h["failed_units"]), "posture": h["security"]["posture"],
              "alerts": [f["title"] for f in h["security"]["findings"]
                         if f["severity"] in {"critical", "high"}][:3]}
             for h in summary["hosts"][:5]]
    return redact_secrets(str(facts), limit=limit)


_HOST_CONTEXT_RE = re.compile(
    r"\b(server|host|hosts|machine|node|vm|instance|operating system|distro|distribution|kernel|"
    r"docker|containers?|systemd|systemctl|package manager|probe|heartbeat|inventory|enrolled|agent|"
    r"running services?|running units?|security|hardening|vulnerabilit\w*|firewall|exposure|"
    r"suid|ssh|listening ports?|open ports?|audit|posture|breach|quarantine)\b",
    re.I,
)
_OS_RE = re.compile(r"\b(os|operating system|distro|distribution|linux|kernel|uname)\b", re.I)
_SERVICE_RE = re.compile(r"\b(service|services|unit|units|systemd|init|running)\b", re.I)
_CONTAINER_RE = re.compile(r"\b(container|containers|docker|docker socket)\b", re.I)
_PKG_RE = re.compile(r"\b(package manager|apt|dnf|yum|apk|pacman)\b", re.I)
_PROBE_RE = re.compile(r"\b(last probe|probe time|last seen|heartbeat|when .{0,20}probed)\b", re.I)
_HOST_RE = re.compile(r"\b(host|server|inventory|enrolled|machine)\b", re.I)
_SECURITY_RE = re.compile(r"\b(security|hardening|vulnerabilit\w*|firewall|exposure|suid|ssh|port|listening|audit|posture|breach|quarantine|self.heal\w*)\b", re.I)


def is_host_question(text: str) -> bool:
    q = _as_text(text, 1000)
    if not q:
        return False
    return bool(_HOST_CONTEXT_RE.search(q) or re.search(r"\b(uptime|up time|memory usage|disk usage|cpu|load)\b",q,re.I)
                or re.search(r"\b(?:is|are)\s+[a-z][a-z0-9_.@-]*(?:\.service)?\s+(?:running|active|up)|\bfailed\s+(?:services?|units?)\b|\b(?:server|host)\s+(?:status|health)\b|\bsnapshot\b", q, re.I))


def answer_host_question(text: str, hosts: list[dict[str, Any]]) -> str | None:
    q = _as_text(text, 1000)
    if not is_host_question(q):
        return None
    if not hosts:
        return ENROLL_HINT
    items = [summarize_host(h) for h in hosts]
    primary = items[0]
    name = primary["hostname"]
    matching = [h for h in items if h["hostname"].lower() in q.lower()]
    if len(items) > 1 and matching and len(matching) == 1:
        primary = matching[0]
        name = primary["hostname"]
    if re.search(r"\b(?:is|are)\s+[a-z][a-z0-9_.@-]*(?:\.service)?\s+(?:running|active|up)|\b(?:status|state)\s+of\s+[a-z][a-z0-9_.@-]*(?:\.service)?", q, re.I):
        unit_match = re.search(r"\b(?:is|are|of)\s+([a-z][a-z0-9_.@-]*(?:\.service)?)", q, re.I)
        unit = unit_match.group(1).lower() if unit_match else ""
        wanted = unit if unit.endswith(".service") else unit + ".service"
        states = {entry.split(":", 1)[0].lower(): entry.split(":", 1)[1] for entry in primary["allowlisted_units"] if ":" in entry}
        actual = wanted if wanted in states else unit
        state = states.get(actual)
        return f"{actual} · {state}" if state else f"{wanted} · not tracked"
    if re.search(r"\b(?:any|which|what|are there)\b.*\bfailed\s+(?:services?|units?)\b|\bfailed\s+(?:services?|units?)\b", q, re.I):
        failed = primary["failed_units"]
        return f"Failed services · {', '.join(failed)}" if failed else "Failed services · none"
    if re.search(r"\b(?:general|overall|full|complete)?\s*(?:server|host)\s+(?:status|health)\b|\bhow is (?:the )?(?:server|host)\b", q, re.I):
        resources = primary["resources"]
        def percent(key: str) -> str:
            value = resources.get(key)
            return f"{value}%" if type(value) in (int, float) and 0 <= value <= 100 else "unknown"
        return f"{name} · Uptime {_fmt_uptime(resources.get('uptime_seconds'))} · CPU {resources.get('load_per_cpu', 'unknown')} · Memory {percent('memory_percent')} · Root disk {percent('disk_percent')} · Last heartbeat {primary['last_heartbeat_at']}"
    if re.search(r"\bwhat changed\b.*\b(?:latest|last)\s+snapshot\b|\bchanges?\b.*\bsnapshot\b", q, re.I):
        return f"Latest snapshot · {primary['last_probe_at']} · {len(primary['failed_units'])} failed services · posture {primary['security']['posture']}"
    if re.search(r"\b(uptime|up time|memory usage|disk usage|cpu|load)\b", q, re.I):
        match = [h for h in hosts if h.get("hostname") and h["hostname"].lower() in q.lower()]
        if len(hosts) > 1 and len(match) != 1:
            return "Which host? " + ", ".join(_as_text(h.get("hostname")) for h in hosts[:5])
        host = (match or hosts)[0]
        metrics = _probe_section(host.get("probe_json"), "resources")
        for label in ("memory", "disk"):
            if label+" usage" in q.lower():
                pct = metrics.get(label+"_percent")
                return f"{label.title()} · {pct}% used" if type(pct) is int and 0<=pct<=100 else "Usage unavailable."
        if re.search(r"\b(cpu|load)\b", q, re.I):
            load = metrics.get("load_per_cpu")
            return f"Load per CPU · {load}" if type(load) in (int, float) and load >= 0 else "CPU load unavailable."
        seconds = metrics.get("uptime_seconds")
        if type(seconds) is not int or seconds < 0:
            return "Uptime hasn’t been reported yet."
        days, rem = divmod(seconds, 86400)
        return f"Uptime · {days}d {rem//3600}h {rem%3600//60}m at last sample."
    items = [summarize_host(h) for h in hosts]
    primary = items[0]
    os_info = primary["os"]
    name = primary["hostname"]
    os_label = f"{os_info['name']} {os_info['version_id']}".strip()

    if _OS_RE.search(q):
        if "kernel" in q.lower():
            return f"Kernel · {os_info['kernel'] or 'unknown'}"
        label = os_info["name"] if os_info["version_id"] in os_info["name"] else os_label
        return f"{label} · {os_info['arch'] or 'unknown architecture'}"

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

    if _SECURITY_RE.search(q):
        sec = primary["security"]
        healing = sec["self_healing"]
        parts = [
            f"Security posture on `{name}`: {sec['posture']} (firewall: {sec['firewall']}; "
            f"self-healing: {healing['mode']}, enabled={healing['enabled']}, gate={healing['breach_gate'] or 'quarantine_on_high'})."
        ]
        high = [f for f in sec["findings"] if f["severity"] in ("critical", "high")]
        others = [f for f in sec["findings"] if f["severity"] not in ("critical", "high")]
        if high:
            parts.append("High/critical findings: " + "; ".join(
                f"[{f['severity']}/{f['remediation_status']}] {f['title']} — {f['remediation']}"
                for f in high[:5]
            ) + ".")
        elif sec["findings"]:
            parts.append("Findings: " + "; ".join(
                f"[{f['severity']}/{f['remediation_status']}] {f['title']}"
                for f in others[:5]
            ) + ".")
        else:
            parts.append("No security findings reported in the latest bounded audit.")
        if healing["actions"]:
            parts.append("Self-healing actions: " + ", ".join(healing["actions"][:5]) + ".")
        parts.append(f"Last probe: {primary['last_probe_at']}.")
        return " ".join(parts)

    if len(items) == 1:
        return f"{name} · Last heartbeat {primary['last_heartbeat_at'] or 'unknown'}"
    return f"{len(items)} enrolled hosts · " + ", ".join(item["hostname"] for item in items[:5])
