import { getTokenPool } from "./opaqueTokens.js";
import type { TokenQueryable } from "./opaqueTokens.js";
import { redactLogText } from "./logRedact.js";

// A single non-overlapping loop per BFF. PostgreSQL coordinates replicas.
export function isMissingHostWatchSchema(error: unknown): boolean {
  const message = redactLogText(error).toLowerCase();
  return /(?:function|relation).*?(?:evaluate_host_watch|host_watch).*?(?:does not exist|not exist)/.test(message)
    || /(?:evaluate_host_watch|host_watch).*?(?:does not exist|not exist)/.test(message);
}

export function startHostWatch(db?: TokenQueryable) {
  let timer: NodeJS.Timeout;
  let stopped = false;
  let failures = 0;
  let missingSchemaLogged = false;
  if ((process.env.SIFI_ENABLE_HOST_WATCH || "true").trim().toLowerCase() === "false") {
    console.info("host_watch_disabled", { reason: "configuration" });
    return () => undefined;
  }
  async function tick() {
    try {
      await (db || getTokenPool()).query("SELECT public.evaluate_host_watch()");
      failures = 0;
    } catch (err: unknown) {
      if (isMissingHostWatchSchema(err)) {
        if (!missingSchemaLogged) {
          missingSchemaLogged = true;
          console.warn("host_watch_disabled", {
            reason: "migration_missing",
            error: redactLogText(err),
          });
        }
        stopped = true;
        return;
      }
      failures = Math.min(4, failures + 1);
      console.warn("host_watch_unavailable", {failures, error: redactLogText(err)});
    }
    if (!stopped) timer = setTimeout(tick, Math.min(240000, 30000 * 2 ** failures) + Math.random()*3000);
  }
  timer = setTimeout(tick, 1000);
  return () => { stopped = true; clearTimeout(timer); };
}
