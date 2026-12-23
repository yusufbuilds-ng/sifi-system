import { Pool, type PoolConfig } from "pg";

function hasValue(v: string | undefined): v is string {
  return typeof v === "string" && v.trim().length > 0;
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

  const host = (opts.hostEnv || ["POSTGRES_HOST", "PGHOST"]).map((k) => process.env[k]).find(hasValue) || "postgres";
  const portRaw = (opts.portEnv || ["POSTGRES_PORT", "PGPORT"]).map((k) => process.env[k]).find(hasValue) || "5432";
  const port = Number(portRaw);
  const database = (opts.databaseEnv || ["POSTGRES_DB", "PGDATABASE"]).map((k) => process.env[k]).find(hasValue) || opts.defaultDatabase || "sifi_db";
  const user = (opts.userEnv || ["SIFI_INGRESS_DB_USER", "POSTGRES_USER", "PGUSER"]).map((k) => process.env[k]).find(hasValue);
  const password = (opts.passwordEnv || ["SIFI_INGRESS_DB_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD"]).map((k) => process.env[k]).find((v) => typeof v === "string");

  if (!user) {
    throw new Error("Missing DB config: set DATABASE_URL or POSTGRES_USER/SIFI_INGRESS_DB_USER/PGUSER");
  }

  return {
    host,
    port: Number.isFinite(port) ? port : 5432,
    database,
    user,
    ...(password !== undefined ? { password } : {}),
    max,
  };
}

export function createPgPool(opts: DbPoolOptions = {}): Pool {
  return new Pool(buildPgPoolConfig(opts));
}
