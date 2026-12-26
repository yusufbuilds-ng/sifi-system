import { Pool, type PoolConfig } from "pg";

function hasValue(v: string | undefined): v is string {
  return typeof v === "string" && v.trim().length > 0;
}

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!hasValue(v)) throw new Error(`Missing required env: ${name}`);
  return v.trim();
}

function sslFromEnvOrUrl(databaseUrl?: string): PoolConfig["ssl"] {
  const mode = (process.env.PGSSLMODE || process.env.DB_SSLMODE || "").trim().toLowerCase();
  if (mode === "disable" || mode === "false" || process.env.DB_SSL === "false") return undefined;
  if (mode === "require" || mode === "no-verify" || process.env.DB_SSL === "true") {
    return { rejectUnauthorized: false };
  }
  // For explicit DATABASE_URL pointing at non-local hosts, default to no-verify SSL unless disabled.
  if (databaseUrl) {
    try {
      const u = new URL(databaseUrl);
      const host = (u.hostname || "").toLowerCase();
      const local = host === "localhost" || host === "127.0.0.1" || host === "postgres" || host === "::1";
      const urlMode = (u.searchParams.get("sslmode") || "").toLowerCase();
      if (urlMode === "disable") return undefined;
      if (urlMode === "require" || urlMode === "no-verify") return { rejectUnauthorized: false };
      if (!local) return { rejectUnauthorized: false };
    } catch {
      // ignore parse errors; let pg surface them
    }
  }
  return undefined;
}

export interface DbPoolOptions {
  max?: number;
  // Which env vars to prefer for fallback user/password.
  userEnv?: string[];
  passwordEnv?: string[];
  databaseEnv?: string[];
  hostEnv?: string[];
  portEnv?: string[];
  defaultDatabase?: string;
}

export function buildPgPoolConfig(opts: DbPoolOptions = {}): PoolConfig {
  const databaseUrl = process.env.DATABASE_URL?.trim();
  const max = opts.max ?? 4;

  if (hasValue(databaseUrl)) {
    const ssl = sslFromEnvOrUrl(databaseUrl);
    return {
      connectionString: databaseUrl,
      max,
      ...(ssl ? { ssl } : {}),
    };
  }

  const hostEnv = opts.hostEnv || ["POSTGRES_HOST", "PGHOST"];
  const portEnv = opts.portEnv || ["POSTGRES_PORT", "PGPORT"];
  const dbEnv = opts.databaseEnv || ["POSTGRES_DB", "PGDATABASE"];
  const userEnv = opts.userEnv || ["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"];
  const passEnv = opts.passwordEnv || ["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"];

  const host = hostEnv.map((k) => process.env[k]).find(hasValue);
  const portRaw = portEnv.map((k) => process.env[k]).find(hasValue);
  const database = dbEnv.map((k) => process.env[k]).find(hasValue) ?? opts.defaultDatabase;
  const user = userEnv.map((k) => process.env[k]).find(hasValue);
  const password = passEnv.map((k) => process.env[k]).find((v) => typeof v === "string" && v.length > 0);

  const missing: string[] = [];
  if (!host) missing.push(hostEnv[0]);
  if (!portRaw) missing.push(portEnv[0]);
  if (!database) missing.push(dbEnv[0]);
  if (!user) missing.push(userEnv[0]);
  if (!password) missing.push(passEnv[0]);
  if (missing.length > 0) {
    throw new Error(`Missing DB config: set DATABASE_URL or ${missing.join(", ")}`);
  }

  const port = Number(portRaw);
  if (!Number.isFinite(port) || port <= 0) {
    throw new Error(`Invalid DB port in ${portEnv[0]}`);
  }

  return {
    host,
    port,
    database,
    user,
    password,
    max,
  };
}

export function createPgPool(opts: DbPoolOptions = {}): Pool {
  return new Pool(buildPgPoolConfig(opts));
}
