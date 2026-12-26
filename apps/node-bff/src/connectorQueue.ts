import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { Queue, Worker, type Job } from "bullmq";
import { redisConnection } from "./ingressQueue.js";
import { CONNECTOR_LIMITS, type ConnectorCommand, type ConnectorScope } from "./connectorPolicy.js";
import { redactLogText } from "./logRedact.js";

export interface ConnectorCommandJob {
  job_id: string;
  tenant_id: string;
  lease_id: string;
  command: ConnectorCommand;
  args: string[];
  scope: ConnectorScope;
  result_token: string;
  timeout_ms: number;
  max_output_bytes: number;
  enqueued_at: string;
}

export interface ConnectorResultJob {
  job_id: string;
  tenant_id: string;
  lease_id: string;
  command: string;
  ok: boolean;
  exit_code: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
  duration_ms: number;
  error?: string;
  stored_at: string;
}

interface LeaseRecord {
  tenant_id: string;
  scopes: ConnectorScope[];
  plan_code: string;
  token_hash: string;
  expires_at: string;
}

interface ResultTokenRecord {
  tenant_id: string;
  lease_id: string;
  command: string;
  token_hash: string;
  expires_at: string;
}

interface BreakerRecord {
  failures: number;
  open_until: number;
}

interface RedisLike {
  eval(script: string, numKeys: number, ...args: Array<string | number>): Promise<unknown>;
  set(key: string, value: string, ...args: Array<string | number>): Promise<unknown>;
  get(key: string): Promise<string | null>;
  incr(key: string): Promise<number>;
  expire(key: string, seconds: number): Promise<number>;
  del(key: string): Promise<number>;
}

export const connectorCommandQueue = new Queue<ConnectorCommandJob>("sifi-commands", {
  connection: redisConnection,
});
export const connectorResultQueue = new Queue<ConnectorResultJob>("sifi-command-results", {
  connection: redisConnection,
});

async function redis(): Promise<RedisLike> {
  return (await connectorCommandQueue.client) as unknown as RedisLike;
}

export function hashConnectorToken(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

const CONSUME_SCRIPT = `
local raw = redis.call('GET', KEYS[1])
if not raw then return nil end
local rec = cjson.decode(raw)
if rec.token_hash ~= ARGV[1] then return nil end
redis.call('DEL', KEYS[1])
return raw
`;

export async function issueConnectorLease(
  leaseId: string,
  record: LeaseRecord,
  ttlSeconds = CONNECTOR_LIMITS.leaseTtlSeconds
): Promise<boolean> {
  const key = `sifi:connector:lease:${record.tenant_id}:${leaseId}`;
  const r = await redis();
  const res = await r.set(key, JSON.stringify(record), "NX", "EX", ttlSeconds);
  return String(res) === "OK";
}

export async function consumeConnectorLease(tenantId: string, leaseId: string, token: string): Promise<LeaseRecord | null> {
  const key = `sifi:connector:lease:${tenantId}:${leaseId}`;
  const raw = await (await redis()).eval(CONSUME_SCRIPT, 1, key, hashConnectorToken(token));
  if (!raw) return null;
  const record = JSON.parse(String(raw)) as LeaseRecord;
  if (record.tenant_id !== tenantId || new Date(record.expires_at).getTime() <= Date.now()) {
    return null;
  }
  return record;
}

export async function registerResultToken(
  jobId: string,
  record: ResultTokenRecord,
  ttlSeconds = CONNECTOR_LIMITS.resultTtlSeconds
): Promise<boolean> {
  const key = `sifi:connector:result-token:${jobId}`;
  const r = await redis();
  const res = await r.set(key, JSON.stringify(record), "NX", "EX", ttlSeconds);
  return String(res) === "OK";
}

export async function consumeResultToken(jobId: string, token: string): Promise<ResultTokenRecord | null> {
  const key = `sifi:connector:result-token:${jobId}`;
  const raw = await (await redis()).eval(CONSUME_SCRIPT, 1, key, hashConnectorToken(token));
  if (!raw) return null;
  const record = JSON.parse(String(raw)) as ResultTokenRecord;
  if (new Date(record.expires_at).getTime() <= Date.now()) return null;
  return record;
}

export async function setStoredResult(jobId: string, tenantId: string, result: ConnectorResultJob): Promise<void> {
  const key = `sifi:connector:result:${tenantId}:${jobId}`;
  await (await redis()).set(
    key,
    JSON.stringify(result),
    "EX",
    CONNECTOR_LIMITS.resultTtlSeconds
  );
}

export async function getStoredResult(jobId: string, tenantId: string): Promise<ConnectorResultJob | null> {
  const raw = await (await redis()).get(`sifi:connector:result:${tenantId}:${jobId}`);
  return raw ? (JSON.parse(raw) as ConnectorResultJob) : null;
}

export async function checkConnectorRateLimit(tenantId: string): Promise<boolean> {
  const key = `sifi:rl:${tenantId}:commands`;
  const r = await redis();
  const count = await r.incr(key);
  if (count === 1) await r.expire(key, 60);
  return count <= CONNECTOR_LIMITS.rateLimitPerMinute;
}

export async function getConnectorBreaker(tenantId: string): Promise<{ open: boolean; retry_after_seconds: number }> {
  const raw = await (await redis()).get(`sifi:cb:${tenantId}`);
  if (!raw) return { open: false, retry_after_seconds: 0 };
  const record = JSON.parse(raw) as BreakerRecord;
  const remaining = Math.ceil((Number(record.open_until) - Date.now()) / 1000);
  return remaining > 0
    ? { open: true, retry_after_seconds: remaining }
    : { open: false, retry_after_seconds: 0 };
}

export async function recordConnectorBreakerFailure(tenantId: string): Promise<void> {
  const key = `sifi:cb:${tenantId}`;
  const r = await redis();
  const raw = await r.get(key);
  const previous = raw ? (JSON.parse(raw) as BreakerRecord) : { failures: 0, open_until: 0 };
  const failures = Math.min(previous.failures + 1, 10);
  const delay = Math.min(
    CONNECTOR_LIMITS.breakerBaseMs * 2 ** (failures - 1),
    CONNECTOR_LIMITS.breakerMaxMs
  );
  const record: BreakerRecord = { failures, open_until: Date.now() + delay };
  await r.set(key, JSON.stringify(record), "EX", Math.ceil(CONNECTOR_LIMITS.breakerMaxMs / 1000) + 60);
}

export async function recordConnectorBreakerSuccess(tenantId: string): Promise<void> {
  await (await redis()).del(`sifi:cb:${tenantId}`);
}

interface ExecutorResult {
  ok?: boolean;
  exit_code?: number;
  stdout?: string;
  stderr?: string;
  truncated?: boolean;
  duration_ms?: number;
  error?: string;
}

async function runAllowlistedExecutor(job: ConnectorCommandJob): Promise<ExecutorResult> {
  const executorPath = process.env.CONNECTOR_EXECUTOR || "/opt/sifi/packaging/connector/executor.mjs";
  const timeoutMs = Math.min(
    Number(job.timeout_ms) || CONNECTOR_LIMITS.commandTimeoutMs,
    CONNECTOR_LIMITS.commandTimeoutMs
  );
  const maxBytes = Math.min(
    Number(job.max_output_bytes) || CONNECTOR_LIMITS.maxOutputBytes,
    CONNECTOR_LIMITS.maxOutputBytes
  );

  return new Promise<ExecutorResult>((resolve, reject) => {
    const child = spawn(process.execPath, [executorPath], {
      shell: false,
      stdio: ["pipe", "pipe", "pipe"],
      env: { PATH: process.env.PATH || "/usr/bin:/bin" },
    });
    let stdout = Buffer.alloc(0);
    let stderr = Buffer.alloc(0);
    let truncated = false;
    let settled = false;

    const timer = setTimeout(() => {
      truncated = true;
      child.kill("SIGKILL");
    }, timeoutMs);

    function append(target: "stdout" | "stderr", chunk: Buffer): void {
      const current = target === "stdout" ? stdout : stderr;
      const combined = Buffer.concat([current, chunk]);
      if (combined.length > maxBytes) {
        truncated = true;
        child.kill("SIGKILL");
      }
      const capped = combined.subarray(0, maxBytes);
      if (target === "stdout") stdout = capped;
      else stderr = capped;
    }

    child.stdout.on("data", (chunk: Buffer) => append("stdout", chunk));
    child.stderr.on("data", (chunk: Buffer) => append("stderr", chunk));
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        const parsed = JSON.parse(stdout.toString("utf8")) as ExecutorResult;
        resolve({ ...parsed, truncated: truncated || Boolean(parsed.truncated) });
      } catch {
        reject(new Error(`connector_executor_unavailable:${code ?? "unknown"}`));
      }
    });
    child.stdin.end(JSON.stringify(job));
  });
}

export function startConnectorWorker(): Worker<ConnectorCommandJob> | null {
  if (process.env.ENABLE_CONNECTOR_WORKER === "false") return null;

  const worker = new Worker<ConnectorCommandJob>(
    "sifi-commands",
    async (job: Job<ConnectorCommandJob>) => {
      const data = job.data;
      const startedAt = Date.now();
      let result: ConnectorResultJob;
      try {
        const executed = await runAllowlistedExecutor(data);
        result = {
          job_id: data.job_id,
          tenant_id: data.tenant_id,
          lease_id: data.lease_id,
          command: data.command,
          ok: Boolean(executed.ok),
          exit_code: typeof executed.exit_code === "number" ? executed.exit_code : null,
          stdout: String(executed.stdout || "").slice(0, data.max_output_bytes),
          stderr: String(executed.stderr || "").slice(0, data.max_output_bytes),
          truncated: Boolean(executed.truncated),
          duration_ms: Number(executed.duration_ms) || Date.now() - startedAt,
          stored_at: new Date().toISOString(),
        };
        await recordConnectorBreakerSuccess(data.tenant_id);
      } catch (err) {
        await recordConnectorBreakerFailure(data.tenant_id);
        console.error("[connector] execution failed", redactLogText(err).slice(0, 300));
        result = {
          job_id: data.job_id,
          tenant_id: data.tenant_id,
          lease_id: data.lease_id,
          command: data.command,
          ok: false,
          exit_code: null,
          stdout: "",
          stderr: "",
          truncated: false,
          duration_ms: Date.now() - startedAt,
          error: "connector_execution_failed",
          stored_at: new Date().toISOString(),
        };
      }

      await connectorResultQueue.add("connector.result", result, {
        jobId: `res-${result.job_id}`,
        attempts: 1,
        removeOnComplete: 200,
        removeOnFail: 200,
      });
      await setStoredResult(result.job_id, result.tenant_id, result);
      return { ok: result.ok, job_id: result.job_id };
    },
    {
      connection: redisConnection,
      concurrency: CONNECTOR_LIMITS.maxConcurrency,
      removeOnComplete: { count: 200 },
      removeOnFail: { count: 200 },
    }
  );

  worker.on("failed", (job, err) => {
    console.error(
      `[connector-worker] failed job=${job?.id}: ${(err?.message || "error").slice(0, 200)}`
    );
  });

  return worker;
}
