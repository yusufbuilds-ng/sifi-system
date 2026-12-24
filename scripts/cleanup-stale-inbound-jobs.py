#!/usr/bin/env python3
import argparse
import os
import re
import socket
import ssl
import sys
from urllib.parse import unquote, urlparse

DEFAULT_JOBS = (
    "web-65c27ed5-4135-447e-89d4-a2c944b6d505",
    "web-d7c6ff36-86ef-423c-87b9-1920c72a089c",
)
EXPECTED_TENANT = "2260b103-384b-490e-8fec-75a50f797fdd"
EXPECTED_STALE_CONN = "b83a518b-24de-4536-a2f2-183ae626a1a9"
QUEUE = "sifi-inbound"
PREFIX = "bull"
LISTS = ("wait", "paused", "active")
ZSETS = ("delayed", "failed", "completed", "prioritized")


def redact(text: str) -> str:
    val = os.getenv("REDIS_URL", "").strip()
    if val:
        text = text.replace(val, "[REDIS_URL]")
    return re.sub(r"\b(?:rediss?):\/\/[^\s\"'<>]+", "[REDACTED_URL]", text)


class RespClient:
    def __init__(self, url: str, timeout: float = 5.0):
        parsed = urlparse(url)
        if parsed.scheme not in {"redis", "rediss"} or not parsed.hostname or not parsed.port:
            raise ValueError("REDIS_URL must be redis:// or rediss:// with host and explicit port")
        self.host = parsed.hostname
        self.port = parsed.port
        self.username = unquote(parsed.username or "")
        self.password = unquote(parsed.password or "")
        db_raw = (parsed.path or "").lstrip("/")
        self.db = int(db_raw) if db_raw.isdigit() else 0
        raw = socket.create_connection((self.host, self.port), timeout=timeout)
        self.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=self.host) if parsed.scheme == "rediss" else raw
        self.buf = b""
        if self.username or self.password:
            args = ["AUTH"]
            if self.username:
                args.append(self.username)
            args.append(self.password)
            self.cmd(*args)
        if self.db:
            self.cmd("SELECT", str(self.db))

    def close(self):
        self.sock.close()

    def _read_line(self) -> bytes:
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("redis closed connection")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n + 2:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("redis closed connection")
            self.buf += chunk
        data, self.buf = self.buf[:n], self.buf[n + 2:]
        return data

    def _read_reply(self):
        line = self._read_line()
        prefix, body = line[:1], line[1:]
        if prefix == b"+":
            return body.decode("utf-8", "replace")
        if prefix == b"-":
            raise RuntimeError(body.decode("utf-8", "replace"))
        if prefix == b":":
            return int(body)
        if prefix == b"$":
            n = int(body)
            return None if n < 0 else self._read_exact(n).decode("utf-8", "replace")
        if prefix == b"*":
            n = int(body)
            return None if n < 0 else [self._read_reply() for _ in range(n)]
        raise RuntimeError(f"unexpected RESP prefix {prefix!r}")

    def cmd(self, *parts: str):
        payload = f"*{len(parts)}\r\n".encode()
        for part in parts:
            raw = str(part).encode("utf-8")
            payload += f"${len(raw)}\r\n".encode() + raw + b"\r\n"
        self.sock.sendall(payload)
        return self._read_reply()


def key(kind: str) -> str:
    return f"{PREFIX}:{QUEUE}:{kind}"


def inspect(client: RespClient, job_id: str) -> dict:
    data = client.cmd("HGET", key(job_id), "data")
    found = {}
    for name in LISTS:
        hits = client.cmd("LRANGE", key(name), 0, -1) or []
        if job_id in hits:
            found[name] = hits.count(job_id)
    for name in ZSETS:
        rank = client.cmd("ZSCORE", key(name), job_id)
        if rank is not None:
            found[name] = rank
    return {"data": data, "structures": found, "exists": bool(client.cmd("EXISTS", key(job_id)))}


def main() -> int:
    ap = argparse.ArgumentParser(description="Targeted BullMQ cleanup for stale sifi-inbound jobs")
    ap.add_argument("--apply", action="store_true", help="Remove the exact listed jobs (default: dry-run)")
    ap.add_argument("--job", action="append", help="Override job ID (repeatable)")
    ap.add_argument("--allow-tenant", action="append", help="Allow a specific tenant_id (default: hardcoded stale tenant)")
    args = ap.parse_args()

    url = os.getenv("REDIS_URL", "").strip()
    if not url:
        print("Missing REDIS_URL", file=sys.stderr)
        return 2
    jobs = tuple(args.job) if args.job else DEFAULT_JOBS
    allowed_tenants = set(args.allow_tenant) if args.allow_tenant else {EXPECTED_TENANT}

    client = RespClient(url)
    try:
        print(redact(f"redis={url} queue={QUEUE} mode={'APPLY' if args.apply else 'DRY-RUN'}"))
        for job_id in jobs:
            info = inspect(client, job_id)
            import json
            try:
                payload = json.loads(info["data"]) if info["data"] else {}
            except ValueError:
                payload = {}
            tenant = str(payload.get("tenant_id") or "")
            conn_id = str(payload.get("channel_connection_id") or "")
            print(redact(f"job={job_id} tenant={tenant or 'unknown'} channel_connection_id={conn_id or 'unknown'} locations={info['structures']} hash_exists={info['exists']}"))
            if not info["data"] and not info["structures"] and not info["exists"]:
                print("  skip: not found")
                continue
            if tenant not in allowed_tenants or (conn_id and conn_id != EXPECTED_STALE_CONN):
                print("  skip: safety check failed (tenant/channel_connection_id mismatch); no changes")
                continue
            if not args.apply:
                print("  dry-run: no changes")
                continue
            for name in LISTS:
                removed = client.cmd("LREM", key(name), 0, job_id)
                if removed:
                    print(f"  LREM {key(name)} -> {removed}")
            for name in ZSETS:
                removed = client.cmd("ZREM", key(name), job_id)
                if removed:
                    print(f"  ZREM {key(name)} -> {removed}")
            if info["exists"]:
                client.cmd("DEL", key(job_id), f"{key(job_id)}:logs")
                print(f"  DEL {key(job_id)} and logs")
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
