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
        "schema_version": 2,
        "os": {"id": "ubuntu", "id_like": "debian", "version_id": "24.04", "name": "Ubuntu", "pretty_name": "Ubuntu 24.04 LTS", "arch": "x86_64", "kernel": "6.8.0"},
        "init": "systemd",
        "pkg_manager": "apt",
        "systemd": {"allowlisted_units": [{"unit": "ssh.service", "active": "active"}, {"unit": "nginx.service", "active": "active"}], "running_units": ["ssh.service", "nginx.service"], "failed_units": []},
        "docker": {"socket_present": True, "socket_path": "/var/run/docker.sock", "docker_socket_accessible": False, "containers": []},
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

    def test_os_question_is_grounded_from_probe(self):
        answer = host_inventory.answer_host_question("What OS is the server running?", [HOST_ROW])
        self.assertIn("Ubuntu 24.04", answer)
        self.assertIn("x86_64", answer)
        self.assertIn("Last probe:", answer)

    def test_service_and_docker_questions_grounded(self):
        services = host_inventory.answer_host_question("Which running services allowlisted?", [HOST_ROW])
        self.assertIn("ssh.service, nginx.service", services)
        docker = host_inventory.answer_host_question("Is docker socket accessible?", [HOST_ROW])
        self.assertIn("present and not accessible", docker)

    def test_no_host_enrolled_returns_enroll_hint(self):
        answer = host_inventory.answer_host_question("What OS is the server running?", [])
        self.assertIn("No host is enrolled to this workspace yet", answer)
        self.assertIn("sudo sifi-aws-agent enroll --server <NODE_BFF_ORIGIN> --token <ENROLLMENT_TOKEN>", answer)

    def test_non_host_question_returns_none(self):
        self.assertIsNone(host_inventory.answer_host_question("What is the weather?", [HOST_ROW]))


if __name__ == "__main__":
    unittest.main()
