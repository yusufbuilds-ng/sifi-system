import { getTokenPool } from "./opaqueTokens.js";

// A single non-overlapping loop per BFF. PostgreSQL coordinates replicas.
export function startHostWatch() {
  let timer: NodeJS.Timeout;
  let stopped = false;
  let failures = 0;
  async function tick() {
    try {
      await getTokenPool().query("SELECT public.evaluate_host_watch()");
      failures = 0;
    } catch {
      failures = Math.min(4, failures + 1);
      console.warn("host_watch_unavailable", {failures});
    }
    if (!stopped) timer = setTimeout(tick, Math.min(240000, 30000 * 2 ** failures) + Math.random()*3000);
  }
  timer = setTimeout(tick, 1000);
  return () => { stopped = true; clearTimeout(timer); };
}
