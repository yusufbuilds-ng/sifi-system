import { spawn } from "node:child_process";

const ARG_RE = /^[A-Za-z0-9_.:/@-]{0,64}$/;
const MAX_TIMEOUT_MS = 5000;
const MAX_OUTPUT_BYTES = 65536;

const ALLOWLIST = {
  status: {
    scope: "status",
    maxArgs: 0,
    build: () => [process.execPath, ["-e", "process.stdout.write('sifi-connector:ok\\n')"]],
  },
  diagnostics: {
    scope: "diagnostics",
    maxArgs: 0,
    build: () => [
      process.execPath,
      ["-e", "process.stdout.write(JSON.stringify({platform:process.platform,arch:process.arch,node:process.version}))"],
    ],
  },
  "deploy:check": {
    scope: "deploy",
    maxArgs: 2,
    build: (args) => [
      process.execPath,
      ["-e", "process.stdout.write(JSON.stringify({target:process.argv[1]||'default',dry_run:true}))", ...args],
    ],
  },
};

let finished = false;
let input = "";

function emit(result) {
  if (finished) return;
  finished = true;
  process.stdout.write(JSON.stringify(result));
}

function fail(error) {
  emit({
    ok: false,
    exit_code: null,
    stdout: "",
    stderr: "",
    truncated: false,
    duration_ms: 0,
    error,
  });
}

function append(buffer, chunk, maxBytes) {
  const combined = Buffer.concat([buffer, chunk]);
  return combined.subarray(0, maxBytes);
}

function run(raw) {
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return fail("invalid_job_json");
  }

  const policy = ALLOWLIST[payload?.command];
  if (!policy) return fail("command_not_allowlisted");
  if (payload?.scope !== policy.scope) return fail("scope_mismatch");
  if (!Array.isArray(payload?.args) || payload.args.length > policy.maxArgs) return fail("invalid_args");
  if (!payload.args.every((arg) => typeof arg === "string" && ARG_RE.test(arg))) return fail("invalid_args");

  const timeoutMs = Math.min(Math.max(Number(payload.timeout_ms) || MAX_TIMEOUT_MS, 100), MAX_TIMEOUT_MS);
  const maxOutputBytes = Math.min(
    Math.max(Number(payload.max_output_bytes) || MAX_OUTPUT_BYTES, 128),
    MAX_OUTPUT_BYTES
  );
  const [command, args] = policy.build(payload.args);
  const startedAt = Date.now();
  const child = spawn(command, args, {
    shell: false,
    stdio: ["ignore", "pipe", "pipe"],
    env: { PATH: process.env.PATH || "/usr/bin:/bin" },
  });

  let stdout = Buffer.alloc(0);
  let stderr = Buffer.alloc(0);
  let truncated = false;

  const timer = setTimeout(() => {
    truncated = true;
    child.kill("SIGKILL");
  }, timeoutMs);

  child.stdout.on("data", (chunk) => {
    if (stdout.length + chunk.length > maxOutputBytes) truncated = true;
    stdout = append(stdout, chunk, maxOutputBytes);
    if (truncated) child.kill("SIGKILL");
  });
  child.stderr.on("data", (chunk) => {
    if (stderr.length + chunk.length > maxOutputBytes) truncated = true;
    stderr = append(stderr, chunk, maxOutputBytes);
    if (truncated) child.kill("SIGKILL");
  });
  child.on("error", () => {
    clearTimeout(timer);
    fail("executor_spawn_failed");
  });
  child.on("close", (code) => {
    clearTimeout(timer);
    emit({
      ok: code === 0 && !truncated,
      exit_code: code,
      stdout: stdout.toString("utf8"),
      stderr: stderr.toString("utf8"),
      truncated,
      duration_ms: Date.now() - startedAt,
    });
  });
}

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  if (input.length + chunk.length > MAX_OUTPUT_BYTES) {
    fail("input_too_large");
    return;
  }
  input += chunk;
});
process.stdin.on("end", () => {
  if (!finished) run(input);
});
process.stdin.on("error", () => fail("stdin_error"));
