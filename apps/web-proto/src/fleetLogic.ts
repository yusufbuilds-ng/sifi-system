export type FleetHost = {
  hostname: string;
  status: string;
  last: string | null;
  checked: string | null;
  sampled: string | null;
};

export type HostLifecycle = {
  key: "online" | "late" | "outage" | "stale" | "unknown";
  label: string;
  detail: string;
};

const STALE_AFTER_MS = 24 * 60 * 60 * 1000;

function ageMs(value: string | null, now: number): number | null {
  if (!value) return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? Math.max(0, now - parsed) : null;
}

function ageLabel(value: string | null, now: number): string {
  const age = ageMs(value, now);
  if (age === null) return "No heartbeat recorded";
  const seconds = Math.round(age / 1000);
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  return hours ? `${days}d ${hours}h ago` : `${days}d ago`;
}

export function hostLifecycle(host: FleetHost, now = Date.now()): HostLifecycle {
  const age = ageMs(host.last, now);
  if (host.status === "unreachable" && age !== null && age >= STALE_AFTER_MS) {
    return { key: "stale", label: "Stale / decommissioned", detail: `Last seen ${ageLabel(host.last, now)}` };
  }
  if (host.status === "unreachable") {
    return { key: "outage", label: "Active outage", detail: `Last seen ${ageLabel(host.last, now)}` };
  }
  if (host.status === "late") {
    return { key: "late", label: "Heartbeat late", detail: `Last seen ${ageLabel(host.last, now)}` };
  }
  if (host.status === "online") {
    return { key: "online", label: "Online", detail: `Last seen ${ageLabel(host.last, now)}` };
  }
  return { key: "unknown", label: "Awaiting heartbeat", detail: ageLabel(host.last, now) };
}

export function isStaleHost(host: FleetHost, now = Date.now()): boolean {
  return hostLifecycle(host, now).key === "stale";
}

export function isActiveOutage(host: FleetHost, now = Date.now()): boolean {
  return hostLifecycle(host, now).key === "outage";
}

export function hostArchiveKey(host: FleetHost): string {
  return host.hostname.trim().toLowerCase();
}

export function visibleFleetHosts<T extends FleetHost>(hosts: T[], archived: ReadonlySet<string>, showArchived: boolean): T[] {
  return hosts.filter((host) => archived.has(hostArchiveKey(host)) === showArchived);
}

export type HostCheck = {
  tool_name: string;
  status: string;
  created_at: string;
  detail: string;
};

export function hostCheckFallback(hosts: FleetHost[], now = Date.now(), limit = 6): HostCheck[] {
  const checks: HostCheck[] = [];
  for (const host of hosts) {
    const timestamp = host.sampled || host.checked || host.last;
    if (!timestamp) continue;
    const lifecycle = hostLifecycle(host, now);
    checks.push({
      tool_name: `${host.hostname} host probe`,
      status: lifecycle.key,
      created_at: timestamp,
      detail: `${lifecycle.label} · ${lifecycle.detail}`,
    });
  }
  return checks
    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
    .slice(0, limit);
}
