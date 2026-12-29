import sys
import types
import unittest
from contextlib import contextmanager
from unittest.mock import patch

sys.modules.setdefault("psycopg", types.SimpleNamespace(connect=None))
sys.modules.setdefault("bullmq", types.SimpleNamespace(Queue=object, Worker=object))
sys.modules.setdefault("fastapi", types.SimpleNamespace(FastAPI=object))
sys.path.insert(0, "/home/semilore/sifi/apps/python-core")

from app import host_inventory  # noqa: E402

TENANT = "2260b103-384b-490e-8fec-75a50f797fdd"

HOST_ROW = {
    "id": "h-1",
    "host_uid": "machine-123",
    "hostname": "web-01",
    "os_name": "Ubuntu",
    "os_version": "24.04",
    "agent_version": "0.1.0",
    "probe_json": {
        "schema_version": 3,
        "os": {"id": "ubuntu", "id_like": "debian", "version_id": "24.04", "name": "Ubuntu", "pretty_name": "Ubuntu 24.04 LTS", "arch": "x86_64", "kernel": "6.8.0"},
        "init": "systemd",
        "pkg_manager": "apt",
        "systemd": {"allowlisted_units": [{"unit": "ssh.service", "active": "active"}, {"unit": "nginx.service", "active": "active"}], "running_units": ["ssh.service", "nginx.service"], "failed_units": []},
        "docker": {"socket_present": True, "socket_path": "/var/run/docker.sock", "docker_socket_accessible": False, "containers": []},
        "security": {
            "schema_version": 1,
            "posture": "high",
            "firewall": "active",
            "listeners": ["0.0.0.0:22 (ssh)"],
            "package_versions": ["openssh-server=9.6p1"],
            "findings": [
                {
                    "id": "ssh_root_login",
                    "category": "auth",
                    "severity": "high",
                    "title": "SSH PermitRootLogin is enabled",
                    "evidence": ["/etc/ssh/sshd_config: PermitRootLogin yes"],
                    "remediation": "Set PermitRootLogin no and use an unprivileged account with sudo.",
                    "remediation_status": "quarantined",
                }
            ],
            "self_healing": {
                "enabled": False,
                "mode": "quarantine",
                "breach_gate": "quarantine_on_high",
                "actions": ["quarantine: high/critical findings present; autonomous restarts suppressed"],
            },
        },
    },
    "last_heartbeat_at": "2026-12-24T10:00:00+00:00",
    "last_probe_at": "2026-12-24T10:00:00+00:00",
    "enrolled_at": "2026-12-24T09:00:00+00:00",
}


class FakeCursor:
    def __init__(self, rows):
        self.rows = rows
        self.executed = []

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def execute(self, sql, params=None):
        self.executed.append((sql, params))

    def fetchall(self):
        return [tuple(row[k] for k in host_inventory.HOST_FIELDS) for row in self.rows]


class FakeConn:
    def __init__(self, rows):
        self.rows = rows
        self.cursor_obj = FakeCursor(rows)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def cursor(self):
        return self.cursor_obj


class HostInventoryTests(unittest.TestCase):
    def test_load_host_inventory_uses_tenant_scoped_query(self):
        fake = FakeConn([HOST_ROW])
        with patch.object(host_inventory, "tenant_conn", return_value=fake) as conn:
            hosts = host_inventory.load_host_inventory(TENANT)
        conn.assert_called_once_with(TENANT)
        sql, params = fake.cursor_obj.executed[0]
        self.assertIn("FROM public.tenant_hosts", sql)
        self.assertEqual(params, (TENANT,))
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]["host_uid"], "machine-123")
        self.assertEqual(hosts[0]["probe_json"]["os"]["id"], "ubuntu")

    def test_uptime_is_not_time_since_enrollment(self):
        row = dict(HOST_ROW)
        self.assertIn("hasn’t been reported",host_inventory.answer_host_question("uptime", [row]))
        row["probe_json"] = {"resources":{"uptime_seconds":90060}}
        self.assertEqual(host_inventory.answer_host_question("What is the server uptime?",[row]),
                         "Uptime · 1d 1h 1m at last sample.")

    def test_os_question_is_grounded_from_probe(self):
        answer = host_inventory.answer_host_question("What OS is the server running?", [HOST_ROW])
        self.assertIn("Ubuntu 24.04", answer)
        self.assertIn("x86_64", answer)
        self.assertNotIn("Last probe:", answer)

    def test_service_and_docker_questions_grounded(self):
        services = host_inventory.answer_host_question("Which running services allowlisted?", [HOST_ROW])
        self.assertIn("ssh.service, nginx.service", services)
        docker = host_inventory.answer_host_question("Is docker socket accessible?", [HOST_ROW])
        self.assertIn("present and not accessible", docker)

    def test_named_service_failed_services_and_general_status_are_grounded(self):
        row = dict(HOST_ROW)
        row["probe_json"] = {
            "resources": {"uptime_seconds": 90060, "memory_percent": 48, "disk_percent": 61, "load_per_cpu": 0.22},
            "os": {"pretty_name": "Ubuntu 24.04", "kernel": "6.8"},
            "systemd": {
                "allowlisted_units": [
                    {"unit": "nginx.service", "active": "active"},
                    {"unit": "worker.service", "active": "failed"},
                ],
                "failed_units": ["worker.service"],
            },
            "security": {"posture": "hardened", "findings": []},
        }
        self.assertIn("nginx.service · active", host_inventory.answer_host_question("is nginx running?", [row]))
        self.assertIn("worker.service", host_inventory.answer_host_question("any failed services?", [row]))
        self.assertIn("Memory 48%", host_inventory.answer_host_question("what is the server status?", [row]))
        self.assertIn("Latest snapshot", host_inventory.answer_host_question("what changed in the latest snapshot?", [row]))

    def test_no_host_enrolled_returns_enroll_hint(self):
        answer = host_inventory.answer_host_question("What OS is the server running?", [])
        self.assertIn("No host is enrolled to this workspace yet", answer)
        self.assertIn("sudo sifi-agent enroll", answer)
        self.assertIn("hidden prompt", answer)

    def test_security_question_is_grounded_and_bounded(self):
        answer = host_inventory.answer_host_question("What security flaws or hardening issues exist?", [HOST_ROW])
        self.assertIn("posture on `web-01`: high", answer)
        self.assertIn("SSH PermitRootLogin is enabled", answer)
        self.assertIn("quarantine", answer)
        self.assertIn("Set PermitRootLogin no", answer)
        context = host_inventory.host_inventory_context([HOST_ROW])
        self.assertIn("SSH PermitRootLogin is enabled", context)

    def test_security_evidence_redacts_tokens(self):
        row = dict(HOST_ROW)
        probe = dict(HOST_ROW["probe_json"])
        sec = dict(probe["security"])
        sec["findings"] = [{**HOST_ROW["probe_json"]["security"]["findings"][0], "evidence": ["token=sifi_tok_abcdef123456"]}]
        probe["security"] = sec
        row["probe_json"] = probe
        answer = host_inventory.answer_host_question("Any security findings?", [row])
        context = host_inventory.host_inventory_context([row])
        self.assertNotIn("sifi_tok_abcdef123456", answer + context)
        self.assertNotIn("evidence", context)

    def test_cloud_agnostic_probe_and_security_findings_parse(self):
        probe = {
            "schema_version": 3,
            "os": {"id": "alpine", "id_like": "", "version_id": "3.20", "name": "Alpine Linux", "pretty_name": "Alpine Linux 3.20", "arch": "aarch64", "kernel": "6.6.30"},
            "init": "openrc",
            "pkg_manager": "apk",
            "security": {
                "schema_version": 1,
                "posture": "warning",
                "firewall": "inactive",
                "listeners": ["0.0.0.0:8080 (http-alt)"],
                "package_versions": ["openssl=1.1.1f-r0"],
                "findings": [
                    {
                        "id": "firewall_inactive",
                        "category": "firewall",
                        "severity": "high",
                        "title": "No active host firewall detected",
                        "evidence": ["ufw: inactive"],
                        "remediation": "Enable ufw/nftables/iptables/pf with a default-deny inbound policy.",
                        "remediation_status": "manual",
                    },
                    {
                        "id": "unexpected_wildcard_listener",
                        "category": "exposure",
                        "severity": "medium",
                        "title": "Unexpected service listening on wildcard address",
                        "evidence": ["0.0.0.0:8080 (http-alt)"],
                        "remediation": "Restrict bind address.",
                        "remediation_status": "escalated",
                    },
                ],
                "self_healing": {"enabled": False, "mode": "quarantine", "breach_gate": "quarantine_on_high", "actions": ["quarantine: high/critical findings present"]},
            },
        }
        row = {**HOST_ROW, "hostname": "edge-arm", "os_name": "Alpine Linux", "os_version": "3.20", "probe_json": probe}
        summary = host_inventory.summarize_host(row)
        self.assertEqual(summary["os"]["name"], "Alpine Linux 3.20")
        self.assertEqual(summary["os"]["arch"], "aarch64")
        self.assertEqual(summary["init"], "openrc")
        self.assertEqual(summary["pkg_manager"], "apk")
        self.assertEqual(len(summary["security"]["findings"]), 2)
        self.assertEqual(summary["security"]["findings"][0]["category"], "firewall")
        self.assertEqual(summary["security"]["findings"][1]["remediation_status"], "escalated")
        answer = host_inventory.answer_host_question("What security flaws exist?", [row])
        self.assertIn("No active host firewall detected", answer)
        self.assertIn("quarantine", answer)
        self.assertNotIn("aws", answer.lower())

    def test_non_host_question_returns_none(self):
        self.assertIsNone(host_inventory.answer_host_question("What is the weather?", [HOST_ROW]))


if __name__ == "__main__":
    unittest.main()
