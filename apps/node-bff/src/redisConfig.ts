import net from "node:net";
import tls from "node:tls";

export interface RedisConnectionConfig {
  host: string;
  port: number;
  username?: string;
  password?: string;
  tls?: Record<string, never>;
}

function hasValue(v: string | undefined): v is string {
  return typeof v === "string" && v.trim().length > 0;
}

export function getRedisConnectionConfig(): RedisConnectionConfig {
  const urlRaw = process.env.REDIS_URL?.trim();
  if (hasValue(urlRaw)) {
    let u: URL;
    try {
      u = new URL(urlRaw);
    } catch {
      throw new Error("Invalid REDIS_URL");
    }
    if (u.protocol !== "redis:" && u.protocol !== "rediss:") {
      throw new Error("Invalid REDIS_URL protocol (expected redis:// or rediss://)");
    }
    const host = u.hostname;
    const portRaw = u.port;
    if (!host || !portRaw) {
      throw new Error("Invalid REDIS_URL (must include host and explicit port)");
    }
    const port = Number(portRaw);
    if (!Number.isFinite(port) || port <= 0) {
      throw new Error("Invalid REDIS_URL (invalid port)");
    }
    const username = decodeURIComponent(u.username || "") || undefined;
    const password = decodeURIComponent(u.password || "") || undefined;
    return {
      host,
      port,
      ...(username ? { username } : {}),
      ...(password ? { password } : {}),
      ...(u.protocol === "rediss:" ? { tls: {} } : {}),
    };
  }

  const host = process.env.REDIS_HOST?.trim();
  if (!hasValue(host)) {
    throw new Error("Missing required env: REDIS_URL or REDIS_HOST");
  }
  const portRaw = process.env.REDIS_PORT?.trim();
  if (!hasValue(portRaw)) {
    throw new Error("Missing required env: REDIS_PORT (or set REDIS_URL)");
  }
  const port = Number(portRaw);
  if (!Number.isFinite(port) || port <= 0) {
    throw new Error("Invalid REDIS_PORT");
  }
  const username = process.env.REDIS_USERNAME?.trim() || undefined;
  const password = process.env.REDIS_PASSWORD;
  return {
    host,
    port,
    ...(username ? { username } : {}),
    ...(hasValue(password) ? { password } : {}),
    ...(process.env.REDIS_TLS === "true" ? { tls: {} } : {}),
  };
}

export function redisSocket(cfg: RedisConnectionConfig): net.Socket {
  if (cfg.tls) {
    return tls.connect({ host: cfg.host, port: cfg.port, servername: cfg.host });
  }
  return net.createConnection({ host: cfg.host, port: cfg.port });
}

function encodeResp(parts: string[]): string {
  return `*${parts.length}\r\n` + parts.map((p) => `$${Buffer.byteLength(p)}\r\n${p}\r\n`).join("");
}

function readOneResp(buf: string): { complete: false } | { complete: true; raw: string; rest: string } {
  if (!buf) return { complete: false };
  const prefix = buf[0];
  if (prefix === "+" || prefix === "-" || prefix === ":") {
    const end = buf.indexOf("\r\n");
    if (end === -1) return { complete: false };
    return { complete: true, raw: buf.slice(0, end), rest: buf.slice(end + 2) };
  }
  if (prefix === "$") {
    const headEnd = buf.indexOf("\r\n");
    if (headEnd === -1) return { complete: false };
    const len = Number(buf.slice(1, headEnd));
    if (len === -1) return { complete: true, raw: buf.slice(0, headEnd), rest: buf.slice(headEnd + 2) };
    const total = headEnd + 2 + len + 2;
    if (buf.length < total) return { complete: false };
    return { complete: true, raw: buf.slice(0, total - 2), rest: buf.slice(total) };
  }
  // Fallback: treat first line as reply.
  const end = buf.indexOf("\r\n");
  if (end === -1) return { complete: false };
  return { complete: true, raw: buf.slice(0, end), rest: buf.slice(end + 2) };
}

export async function redisCommand(parts: string[], timeoutMs = 1500): Promise<string> {
  const cfg = getRedisConnectionConfig();
  return await new Promise((resolve, reject) => {
    const socket = redisSocket(cfg);
    let buf = "";
    let authed = !cfg.password;
    let commandSent = false;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(err);
    };
    const ok = (value: string) => {
      if (settled) return;
      settled = true;
      socket.end();
      resolve(value);
    };

    socket.setTimeout(timeoutMs);
    socket.on("timeout", () => fail(new Error("redis_timeout")));
    socket.on("error", (err) => fail(err instanceof Error ? err : new Error("redis_error")));

    socket.on("connect", () => {
      if (cfg.password) {
        const auth = cfg.username ? ["AUTH", cfg.username, cfg.password] : ["AUTH", cfg.password];
        socket.write(encodeResp(auth));
      } else {
        commandSent = true;
        socket.write(encodeResp(parts));
      }
    });

    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      while (true) {
        const parsed = readOneResp(buf);
        if (!parsed.complete) return;
        buf = parsed.rest;
        if (!authed) {
          authed = true;
          if (parsed.raw.startsWith("-")) {
            fail(new Error(`redis_auth_failed:${parsed.raw.slice(1)}`));
            return;
          }
          if (!commandSent) {
            commandSent = true;
            socket.write(encodeResp(parts));
          }
          continue;
        }
        ok(parsed.raw.trim());
        return;
      }
    });
  });
}
