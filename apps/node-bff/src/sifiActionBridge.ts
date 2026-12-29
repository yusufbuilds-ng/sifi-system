import { spawn } from "node:child_process";
import path from "node:path";
import { redactLogText } from "./logRedact.js";

export type BridgeResult = {
  ok: boolean;
  status: "executed" | "approval_required" | "blocked" | "error";
  error?: string | null;
  message?: string;
  output?: unknown;
  decision?: unknown;
};

const DEFAULT_TIMEOUT_MS = 15000;

export async function runSifiBridge(payload: Record<string, unknown>): Promise<BridgeResult> {
  const python = (process.env.SIFI_PYTHON_BIN || "python3").trim() || "python3";
  const cwd = (process.env.SIFI_BRIDGE_CWD || process.cwd()).trim() || process.cwd();
  const script = (process.env.SIFI_BRIDGE_SCRIPT || "").trim();
  const args = script
    ? [script]
    : ["-m", "sifi.bridge"];
  const timeoutMs = Math.max(1000, Math.min(60000, Number(process.env.SIFI_BRIDGE_TIMEOUT_MS || DEFAULT_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS));

  return await new Promise<BridgeResult>((resolve) => {
    const child = spawn(python, args, {
      cwd,
      env: {
        ...Object.fromEntries(["SIFI_BRIDGE_TENANT_ID", "SIFI_HOST_BASE_URL", "SIFI_HOST_TOKEN", "SIFI_HOST_CLIENT_ID",
          "SIFI_ALLOWED_TOOLS", "SIFI_ALLOWED_SENDER_IDS", "SIFI_ALLOWED_DB_TARGETS"]
          .filter(key => process.env[key] !== undefined).map(key => [key, process.env[key]])),
        SIFI_ALLOW_DESTRUCTIVE: "false",
        SIFI_APPROVAL_ID: String(payload.approval_id || ""),
        PYTHONNOUSERSITE: "1",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      resolve({ ok: false, status: "error", error: "bridge_timeout", message: "Action bridge timed out." });
    }, timeoutMs);
    child.stdout.on("data", (d) => { stdout += String(d); if (stdout.length > 20000) stdout = stdout.slice(0, 20000); });
    child.stderr.on("data", (d) => { stderr += String(d); if (stderr.length > 4000) stderr = stderr.slice(0, 4000); });
    child.on("error", (err) => {
      clearTimeout(timer);
      console.warn("[chat] sifi bridge spawn failed", redactLogText(err));
      resolve({ ok: false, status: "error", error: "bridge_unavailable", message: "Action bridge unavailable." });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (code !== 0 && !stdout.trim()) {
        console.warn("[chat] sifi bridge failed", redactLogText(stderr || `exit_${code}`));
        resolve({ ok: false, status: "error", error: "bridge_failed", message: "Action bridge failed." });
        return;
      }
      try {
        const parsed = JSON.parse(stdout.trim() || "{}");
        if (!parsed || typeof parsed !== "object") throw new Error("bad_json");
        resolve(parsed as BridgeResult);
      } catch {
        console.warn("[chat] sifi bridge bad json", redactLogText(stderr || stdout));
        resolve({ ok: false, status: "error", error: "bridge_bad_response", message: "Action bridge returned invalid response." });
      }
    });
    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

/** User supplied commands and code are data for the chat model, never actions. */
export function looksLikePastedCode(text: string): boolean {
  const value = String(text || "").trim();
  if (!value) return false;
  return /^```/.test(value) || /(?:^|[\n;|])\s*(?:#!|sudo\b|systemctl\b|service\b|docker\b|kubectl\b|psql\b|mysql\b|bash\b|sh\b|python(?:3)?\b|node\b|npm\b|curl\b|wget\b|apt(?:-get)?\b|dnf\b|yum\b|rm\b|cat\b|grep\b|find\b)/i.test(value)
    || /(?:\$\(|&&|\|\||>>?|<<?|\b(?:SELECT|INSERT|UPDATE|DELETE|ALTER|DROP|CREATE)\b\s+.+\b(?:FROM|INTO|TABLE|DATABASE)\b)/is.test(value);
}

export function detectHostAction(text: string): { action: string; args: Record<string, unknown>; destructive: boolean } | null {
  const t = String(text || "").trim().toLowerCase();
  if (!t) return null;
  if (looksLikePastedCode(text)) return null;
  // explicit/destructive requests are never auto-executed here; they go through bridge gate as non-allowlisted/destructive.
  const asks = /\b(run|execute|check|show|get|fetch|restart|stop|start|reboot|delete|remove|install|apply|fix|patch|deploy|run command|shell)\b/.test(t);
  // command-like but not safely mappable: return a sentinel so we escalate/block cleanly (no shell).
  if (/\b(allow[ _-]?list|whitelist|authorized_keys|nftables|run command|shell|bash|powershell|restart|stop|start|reboot|delete|remove|install|apply|fix|patch|deploy)\b/.test(t)) {
    return { action: "host.exec.requested", args: { request: String(text || "").slice(0, 500) }, destructive: true };
  }
  if (!asks) return null;

  // safe allowlisted read-only actions
  if (/\b(host|server)\s+(status|health)\b/.test(t) || /\bstatus of (host|server)\b/.test(t)) return { action: "host.status", args: {}, destructive: false };
  if (/\b(probe|snapshot|telemetry)\b/.test(t) && /\b(host|server|run|check|show|get)\b/.test(t)) return { action: "host.probe", args: {}, destructive: false };
  if (/\b(service|services|systemd|units)\b/.test(t) && /\b(status|list|check|show|running)\b/.test(t)) return { action: "host.services", args: {}, destructive: false };
  if (/\b(docker|container|containers)\b/.test(t) && /\b(ps|status|running|list|check|show)\b/.test(t)) return { action: "docker.ps", args: {}, destructive: false };
  if (/\b(db|database|postgres)\b/.test(t) && /\b(health|status|check)\b/.test(t)) return { action: "db.health", args: {}, destructive: false };
  if (/\b(ping|connectivity|network)\b/.test(t)) {
    const m = t.match(/\b(?:ping|check)\s+([a-z0-9.-]{1,253})\b/);
    return { action: "net.ping", args: m ? { host: m[1] } : {}, destructive: false };
  }

  return null;
}
