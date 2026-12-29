const SENSITIVE_KEY_RE = /secret|token|password|api[_-]?key|private|credential|authorization|cookie|session|bearer|environ|\benv\b|\.env/i;
const SECRET_ASSIGNMENT_RE = /(SIFI_AGENT_HOST_SECRET|GROQ_API_KEY|LLM_API_KEY|TELEGRAM_BOT_TOKEN|SESSION_SIGNING_SECRET|CHANNEL_CREDENTIALS_KEY|POSTGRES_PASSWORD|REDIS_PASSWORD|SIFI_ENROLL_TOKEN)\s*[=:]\s*\S+/gi;
const TOKEN_VALUE_RE = /\b(sifi_tok|sifi_host|sifi_enroll)_[A-Za-z0-9_-]{8,}\b/g;
const CONNECTION_URL_RE = /(?:postgres(?:ql)?|rediss?|amqps?):\/\/[^\s"']+/gi;

export function redactContextText(value: string, limit = 600): string {
  return value
    .replace(/\b(?:gsk_|sk-)[A-Za-z0-9_-]{8,}/g,"[REDACTED]")
    .replace(/\b(password|secret|token|api[_-]?key)\s*[:=]\s*[^\s,;]+/gi,"$1=[REDACTED]")
    .replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*/gi, "[REDACTED]")
    .replace(/["']?[\w-]{0,80}(?:secret|token|password|api[_-]?key|cookie|authorization)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\n,;]+)/gi,"[REDACTED]")
    .replace(SECRET_ASSIGNMENT_RE, "$1=[REDACTED]")
    .replace(TOKEN_VALUE_RE, "$1_[REDACTED]")
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, "Bearer [REDACTED]")
    .replace(CONNECTION_URL_RE, "[REDACTED_URL]")
    .slice(0, limit);
}

export function sanitizeHostContext(value: unknown, depth = 0): unknown {
  if (value instanceof Date) return value.toISOString();
  if (depth >= 7) return "[pruned]";
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) =>
      typeof item === "string" ? redactContextText(item, 300) : sanitizeHostContext(item, depth + 1)
    );
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [rawKey, item] of Object.entries(value as Record<string, unknown>).slice(0, 40)) {
      const key = rawKey.slice(0, 64);
      if (SENSITIVE_KEY_RE.test(key)) continue;
      if (typeof item === "string") out[key] = redactContextText(item);
      else if (typeof item === "number" || typeof item === "boolean" || item === null) out[key] = item;
      else out[key] = sanitizeHostContext(item, depth + 1);
    }
    return out;
  }
  if (typeof value === "string") return redactContextText(value);
  return value;
}

function asText(value: unknown, limit = 160): string {
  return typeof value === "string" ? value.trim().slice(0, limit) : "";
}

function asObject(value: unknown): Record<string, unknown> {
  if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, unknown>;
    } catch {
      return {};
    }
  }
  return {};
}

function activeUnits(probe: Record<string, unknown>): string {
  const systemd = asObject(probe.systemd);
  const allowlisted = Array.isArray(systemd.allowlisted_units) ? systemd.allowlisted_units : [];
  const active: string[] = [];
  for (const entry of allowlisted) {
    const unit = asObject(entry);
    const name = asText(unit.unit, 80);
    const state = asText(unit.active, 32).toLowerCase();
    if (name && state === "active") active.push(name);
  }
  if (active.length) return active.slice(0, 10).join(", ");
  const running = Array.isArray(systemd.running_units)
    ? systemd.running_units.map((u) => asText(u, 80)).filter(Boolean)
    : [];
  return running.length ? running.slice(0, 10).join(", ") : "none reported";
}

function openFindings(probe: Record<string, unknown>): { openHighCount: number; titles: string[] } {
  const security = asObject(probe.security);
  const findings = Array.isArray(security.findings) ? security.findings : [];
  const resolvedRe = /^(resolved|remediated|closed|suppressed|fixed)$/i;
  let openHighCount = 0;
  const titles: string[] = [];
  for (const entry of findings) {
    const finding = asObject(entry);
    const severity = asText(finding.severity, 20).toLowerCase();
    const status = asText(finding.remediation_status, 40).toLowerCase();
    const isOpen = !resolvedRe.test(status);
    if (isOpen && (severity === "critical" || severity === "high")) {
      openHighCount += 1;
      const title = asText(finding.title, 160);
      if (title) titles.push(`[${severity}] ${title}`);
    }
  }
  return { openHighCount, titles: titles.slice(0, 6) };
}


export const checkOffer = "No action ran. Show the latest recorded host status? Reply yes within five minutes.";
export function toolEnvelope(text: string) {
  return /<\/?(?:tool_call|function_call|tool_use)>|(?:["']?(?:action|tool_calls?|function_call|action_input)["']?\s*[:=])/i.test(text)
    && (/["']?(?:action|tool_calls?|function_call|action_input)["']?\s*[:=]/i.test(text) || /<\/?(?:tool_call|function_call|tool_use)>/i.test(text));
}

export function displayText(input: unknown) {
  const text = typeof input === "string" ? input : "";
  if (toolEnvelope(text)) return "Tool data hidden. No execution confirmed.";
  return redactContextText(text,4000).replace(/\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b/gi,"[identifier]");
}

function number(value: unknown, max = Number.MAX_SAFE_INTEGER) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= max ? value : null;
}
function timestamp(value: unknown) {
  const ms = value instanceof Date ? value.valueOf() : Date.parse(asText(value));
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}
function duration(seconds: number) {
  const minutes = Math.floor(seconds/60);
  return [minutes>=1440 ? Math.floor(minutes/1440)+"d" : "", minutes>=60 ? Math.floor(minutes/60)%24+"h" : "", minutes%60+"m"].filter(Boolean).join(" ");
}

function ageLabel(value: string | null): string {
  if (!value) return "unknown";
  const seconds = Math.max(0, Math.round((Date.now() - Date.parse(value)) / 1000));
  return seconds < 60 ? `${seconds}s ago` : seconds < 3600 ? `${Math.floor(seconds / 60)}m ago` : `${Math.floor(seconds / 3600)}h ago`;
}

function serviceState(value: unknown): { unit: string; state: string }[] {
  if (!Array.isArray(value)) return [];
  return value.slice(0, 40).map((entry) => {
    const row = asObject(entry);
    return { unit: asText(row.unit, 100), state: asText(row.state ?? row.active, 32).toLowerCase() || "unknown" };
  }).filter((entry) => entry.unit);
}

export function hostReading(value: unknown) {
  const row = asObject(value);
  const probe = asObject(row.probe_json);
  const metrics = asObject(probe.resources);
  const os = asObject(probe.os);
  const last = timestamp(row.last_heartbeat_at);
  const sampled = timestamp(row.last_probe_at);
  const age = last ? (Date.now()-Date.parse(last))/1000 : null;
  const uptime = number(metrics.uptime_seconds ?? probe.uptime_seconds);
  const failed = asObject(probe.systemd).failed_units;
  const services = serviceState(row.service_states).length ? serviceState(row.service_states) : serviceState(asObject(probe.systemd).allowlisted_units);
  const failedUnits = services.filter((entry) => ["failed", "exited"].includes(entry.state)).map((entry) => entry.unit);
  const runningUnits = services.filter((entry) => ["active", "running"].includes(entry.state)).map((entry) => entry.unit);
  const failedList = Array.isArray(failed) ? failed.map((unit) => asText(unit, 100)).filter(Boolean) : [];
  const serviceAvailable = asObject(probe.systemd).available === true || services.length > 0;
  return {
    hostname: displayText(asText(row.hostname,100)) || "Unnamed host",
    status: age===null ? "unknown" : age>300 ? "unreachable" : age>120 ? "late" : "online",
    last, sampled, checked:timestamp(row.checked_at), changed:timestamp(row.changed_at),
    codes: Array.isArray(row.codes) ? row.codes.filter(c=>typeof c==="string" && /^[a-z_]{1,30}$/.test(c)) : [],
    uptime:uptime===null ? null : duration(uptime),
    memory:number(metrics.memory_percent,100), disk:number(metrics.disk_percent,100), load:number(metrics.load_per_cpu),
    os:displayText(asText(os.pretty_name)||[asText(row.os_name),asText(row.os_version)].join(" ").trim()),
    kernel:displayText(asText(os.kernel)), active:displayText(activeUnits(probe)),
    services, failedUnits: failedUnits.length ? failedUnits : (Array.isArray(failed) ? failed.map((unit) => asText(unit, 100)).filter(Boolean) : []),
    runningUnits, serviceAvailable,
    failures:serviceAvailable && (failedList.length > 0 || failedUnits.length > 0) ? (failedUnits.length || failedList.length) : (serviceAvailable ? 0 : null), high:openFindings(probe).openHighCount,
    heartbeatAge: ageLabel(last),
  };
}

export function operatorReply(text:string, hosts:ReturnType<typeof hostReading>[],
  history:{role:string;content:string;offered?:boolean}[], admin:boolean): string|null {
  const q = text.toLowerCase().trim().replace(/[.!?]+$/, "");
  const previous = history.filter(m=>m.role==="assistant").at(-1);
  const pending = admin && previous?.offered && previous.content===checkOffer;
  const yes = /^(yes|y|sure|ok|go ahead|yes please)$/.test(q);
  if (/^(hi|hey|hello)$/.test(q)) return pending ? checkOffer : "Hi. What would you like to check?";
  if (yes && !pending) return "No check is pending. What should I check?";
  if (/^(no|cancel)$/.test(q)) return pending ? "Check cancelled." : "No check is pending.";
  if (/^(who|what) are you$/.test(q)) return "I’m SIFI. I report server health and run approved read-only checks.";
  if (/\b(allowlist|whitelist|authorized_keys|nftables)\b/.test(q)) return "Access rules are managed out of band by the owner. I cannot change them.";
  const intent = yes ? "status" : q.match(/\b(uptime|up time|how long .*been (?:up|running)|kernel|os|operating system|disk|memory|ram|cpu|processor|load|heartbeat|host status|server status|failed services|running services|service status|services|systemd|snapshot|probe|telemetry)\b|\b(?:is|are)\s+[a-z][a-z0-9_.@-]*(?:\.service)?\s+(?:running|active|up|status)\b/)?.[0];
  if (!intent || /^(explain|define|what (?:does|is (?:a|an)))\b/.test(q)) return null;
  if (!admin) return "Host readings require administrator access.";
  if (!hosts.length) return "No host has reported yet.";
  const named = hosts.filter(h=>q.includes(h.hostname.toLowerCase()));
  if (hosts.length>1 && named.length!==1) return "Which host? "+hosts.map(h=>h.hostname).join(", ");
  const h = named[0] || hosts[0];
  const stale = !h.sampled || Date.now()-Date.parse(h.sampled)>600000 || h.status!=="online";
  const suffix = stale ? " · Last sample "+(h.sampled || "time unknown") : "";
  const requestedUnit = q.match(/\b([a-z][a-z0-9_.@-]*(?:\.service)?)\b\s+(?:running|active|up|status)|\b(?:is|are)\s+([a-z][a-z0-9_.@-]*(?:\.service)?)\s+(?:running|active|up)/i)?.[1] || q.match(/\b(?:is|are)\s+([a-z][a-z0-9_.@-]*(?:\.service)?)\s+(?:running|active|up)/i)?.[1];
  if (requestedUnit && /\b(running|active|up|status)\b/.test(q) && (q.includes("service") || q.includes("systemd") || h.services.some((entry) => entry.unit.toLowerCase().includes(requestedUnit.toLowerCase())))) {
    const wanted = requestedUnit.endsWith(".service") ? requestedUnit : `${requestedUnit}.service`;
    const state = h.services.find((entry) => entry.unit.toLowerCase() === wanted.toLowerCase() || entry.unit.toLowerCase() === requestedUnit.toLowerCase());
    return state ? `${state.unit} · ${state.state}` : `${wanted} · not tracked`;
  }
  if (/\b(any|which|what|are there)\b.*\bfailed\s+(?:services?|units?)\b|\bfailed\s+(?:services?|units?)\b/.test(q)) {
    return h.failedUnits.length ? `Failed services · ${h.failedUnits.join(", ")}` : "Failed services · none";
  }
  if (/\bwhat changed\b.*\b(?:latest|last)\s+snapshot\b|\bchanges?\b.*\bsnapshot\b/.test(q)) {
    return `Latest snapshot · ${h.sampled || "not reported"} · ${h.codes.length ? "Alerts: " + h.codes.join(", ") : "No monitor changes recorded"}`;
  }
  if (/\b(?:general|overall|full|complete)?\s*(?:server|host)\s+(?:status|health)\b|\bhow is (?:the )?(?:server|host)\b/.test(q)) {
    return `${h.hostname} · ${h.status} · Uptime ${h.uptime || "unknown"} · CPU ${h.load ?? "unknown"} · Memory ${h.memory === null ? "unknown" : h.memory + "%"} · Root disk ${h.disk === null ? "unknown" : h.disk + "%"} · Heartbeat ${h.heartbeatAge}`;
  }
  if (intent==="heartbeat" || intent.endsWith("status")) return h.hostname+" · "+h.status+" · Last heartbeat "+(h.last||"not recorded");
  if (["services", "service status", "systemd", "running services"].includes(intent)) return h.serviceAvailable ? `Services · ${h.services.length ? h.services.map((entry) => `${entry.unit}=${entry.state}`).join(", ") : h.active}` : "Services · unavailable";
  if (intent==="failed services") return "Failed services · "+(h.failures??"unknown")+suffix;
  if (["snapshot", "probe", "telemetry"].includes(intent)) return `Latest snapshot · ${h.sampled || "not reported"} · CPU ${h.load ?? "unknown"} · Memory ${h.memory === null ? "unknown" : h.memory + "%"} · Root disk ${h.disk === null ? "unknown" : h.disk + "%"}`;
  if (intent==="kernel" || intent==="os" || intent==="operating system") return ((intent==="kernel"?h.kernel:h.os) || "Not reported") + suffix;
  if (["load", "cpu", "processor"].includes(intent)) return "Load per CPU · "+(h.load??"unknown")+suffix;
  if (["disk","memory","ram"].includes(intent)) {
    const n = intent==="disk"?h.disk:h.memory;
    return (intent==="disk"?"Root disk":"Memory")+" · "+(n===null?"unknown":n+"% used")+suffix;
  }
  return h.uptime===null ? "Uptime hasn’t been reported yet." : "Uptime · "+h.uptime+suffix;
}

export function bridgeMessage(action:string, bridge:{ok:boolean;status?:string;output?:unknown}) {
  const label = action==="host.services" ? "Services" : action==="host.probe" ? "Host probe" : "Host status";
  if (!bridge.ok || bridge.status!=="executed") return label+" · "+(bridge.status==="blocked"?"Blocked":"Check incomplete");
  const result = asObject(bridge.output);
  const state = asText(result.status).toLowerCase();
  return label+" · "+(["online","offline","healthy","unhealthy","degraded"].includes(state)?state:"Check completed");
}
