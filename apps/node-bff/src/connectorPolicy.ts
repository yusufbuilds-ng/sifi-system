export const CONNECTOR_SCOPES = ["status", "diagnostics", "deploy"] as const;
export type ConnectorScope = (typeof CONNECTOR_SCOPES)[number];
export type ConnectorPlanCode = "starter" | "growth" | "scale";

export const PLAN_CONNECTOR_SCOPES: Record<ConnectorPlanCode, readonly ConnectorScope[]> = {
  starter: ["status"],
  growth: ["status", "diagnostics"],
  scale: ["status", "diagnostics", "deploy"],
};

export const CONNECTOR_COMMANDS = {
  status: { scope: "status", maxArgs: 0 },
  diagnostics: { scope: "diagnostics", maxArgs: 0 },
  "deploy:check": { scope: "deploy", maxArgs: 2 },
} as const;
export type ConnectorCommand = keyof typeof CONNECTOR_COMMANDS;

export const CONNECTOR_LIMITS = {
  leaseTtlSeconds: 300,
  resultTtlSeconds: 600,
  rateLimitPerMinute: 30,
  maxConcurrency: 4,
  breakerBaseMs: 5_000,
  breakerMaxMs: 300_000,
  commandTimeoutMs: 5_000,
  maxOutputBytes: 65_536,
} as const;

const ARG_RE = /^[A-Za-z0-9_.:/@-]{0,64}$/;

export function isConnectorScope(value: unknown): value is ConnectorScope {
  return typeof value === "string" && (CONNECTOR_SCOPES as readonly string[]).includes(value);
}

export function isConnectorCommand(value: unknown): value is ConnectorCommand {
  return typeof value === "string" && value in CONNECTOR_COMMANDS;
}

export function planAllowsScope(planCode: string, scope: ConnectorScope): boolean {
  const allowed = PLAN_CONNECTOR_SCOPES[planCode as ConnectorPlanCode];
  return Boolean(allowed?.includes(scope));
}

export function validateConnectorArgs(command: ConnectorCommand, value: unknown): string[] | null {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) return null;
  const maxArgs = CONNECTOR_COMMANDS[command].maxArgs;
  if (value.length > maxArgs) return null;
  const args: string[] = [];
  for (const item of value) {
    if (typeof item !== "string" || !ARG_RE.test(item)) return null;
    args.push(item);
  }
  return args;
}
