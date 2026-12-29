import { BlockList, isIP } from "node:net";
import { execFile as execFileCallback } from "node:child_process";
import { promisify } from "node:util";
import type { Request, Response } from "express";
import { redactLogText } from "./logRedact.js";

const execFile = promisify(execFileCallback);
const FIREWALL_CACHE_TTL_MS = 10_000;
const COMMAND_TIMEOUT_MS = 2_000;

type AddressRule = { address: string; prefix: number; family: 4 | 6 };

export interface FirewallSnapshot {
  backend: "ufw" | "nftables" | "iptables";
  unrestricted: boolean;
  addresses: readonly AddressRule[];
}

export interface FirewallReader {
  read(): Promise<FirewallSnapshot | null>;
}

export type FirewallCommandRunner = (command: string, args: readonly string[]) => Promise<string>;
type DiagnosticLogger = (event: string, details: Record<string, unknown>) => void;

const defaultCommandRunner: FirewallCommandRunner = async (command, args) => {
  const result = await execFile(command, [...args], {
    encoding: "utf8",
    timeout: COMMAND_TIMEOUT_MS,
    maxBuffer: 128 * 1024,
  });
  return result.stdout;
};

function parseRuleToken(raw: string): AddressRule | null {
  const token = raw.trim().replace(/^[\[{(]+|[\]},;)]+$/g, "");
  if (!token || /^anywhere(?:\s+\(v6\))?$/i.test(token)) return null;
  const [address, prefixText] = token.split("/", 2);
  const family = isIP(address);
  if (family !== 4 && family !== 6) return null;
  const prefix = prefixText === undefined ? family === 4 ? 32 : 128 : Number(prefixText);
  const maxPrefix = family === 4 ? 32 : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) return null;
  return { address, prefix, family };
}

function ruleIsUnrestricted(rule: AddressRule): boolean {
  return (rule.family === 4 && rule.address === "0.0.0.0" && rule.prefix === 0)
    || (rule.family === 6 && rule.address === "::" && rule.prefix === 0);
}

function snapshot(backend: FirewallSnapshot["backend"], rules: AddressRule[], unrestricted = false): FirewallSnapshot {
  return { backend, unrestricted: unrestricted || rules.some(ruleIsUnrestricted), addresses: rules };
}

export function parseUfwAllowlist(output: string): FirewallSnapshot | null {
  if (/^\s*Status:\s*inactive\s*$/im.test(output)) return null;
  if (!/^\s*Status:\s*active\s*$/im.test(output)) return null;

  const rules: AddressRule[] = [];
  let unrestricted = false;
  for (const line of output.split(/\r?\n/)) {
    const match = line.match(/\bALLOW\b(.*)$/i);
    if (!match) continue;
    const source = match[1].trim().replace(/^IN\s+/i, "");
    if (/^OUT\b/i.test(source)) continue;
    if (/^Anywhere(?:\s+\(v6\))?$/i.test(source)) {
      unrestricted = true;
      continue;
    }
    const parsed = source.split(/\s+/).map(parseRuleToken).filter((rule): rule is AddressRule => rule !== null);
    rules.push(...parsed);
  }
  return snapshot("ufw", rules, unrestricted);
}

function parseNftAddressRules(line: string): AddressRule[] {
  const source = line.match(/\bsaddr\s+(.+?)(?:\s+(?:tcp|udp|ip|ip6|ct|counter|accept|drop|reject)\b|$)/i)?.[1];
  if (!source) return [];
  return source.split(/[\s{},]+/).map(parseRuleToken).filter((rule): rule is AddressRule => rule !== null);
}

export function parseNftablesAllowlist(output: string): FirewallSnapshot | null {
  if (!output.trim()) return null;
  const rules: AddressRule[] = [];
  let sawSourceRule = false;
  for (const line of output.split(/\r?\n/)) {
    if (!/\baccept\b/i.test(line) || !/\bsaddr\b/i.test(line)) continue;
    sawSourceRule = true;
    rules.push(...parseNftAddressRules(line));
  }
  return sawSourceRule && rules.length > 0 ? snapshot("nftables", rules) : null;
}

export function parseIptablesAllowlist(output: string): FirewallSnapshot | null {
  if (!output.trim()) return null;
  const rules: AddressRule[] = [];
  for (const line of output.split(/\r?\n/)) {
    if (!/-j\s+ACCEPT\b/i.test(line)) continue;
    const match = line.match(/(?:^|\s)-s\s+(\S+)/i);
    if (!match) continue;
    const rule = parseRuleToken(match[1]);
    if (rule) rules.push(rule);
  }
  return rules.length > 0 ? snapshot("iptables", rules) : null;
}

export class HostFirewallAllowlist implements FirewallReader {
  private cache: { expiresAt: number; value: FirewallSnapshot | null } | null = null;
  private readonly ttlMs: number;
  private readonly run: FirewallCommandRunner;
  private readonly logger: DiagnosticLogger;

  constructor(options: { ttlMs?: number; run?: FirewallCommandRunner; logger?: DiagnosticLogger } = {}) {
    this.ttlMs = options.ttlMs ?? FIREWALL_CACHE_TTL_MS;
    this.run = options.run ?? defaultCommandRunner;
    this.logger = options.logger ?? ((event, details) => console.warn(event, details));
  }

  async read(): Promise<FirewallSnapshot | null> {
    const now = Date.now();
    if (this.cache && this.cache.expiresAt > now) return this.cache.value;
    let value: FirewallSnapshot | null = null;
    let diagnostic = "no_supported_backend";
    let diagnosticError = "";
    try {
      const ufw = parseUfwAllowlist(await this.run("ufw", ["status"]));
      if (ufw) value = ufw;
      else diagnostic = "ufw_inactive_or_unreadable";
    } catch (error) {
      diagnostic = `ufw_${(error as { code?: string }).code || "unavailable"}`;
      diagnosticError = redactLogText(error);
    }
    if (!value) {
      try {
        value = parseNftablesAllowlist(await this.run("nft", ["list", "ruleset"]));
        if (!value) diagnostic = "nftables_unsupported_or_empty";
      } catch (error) {
        diagnostic = `nftables_${(error as { code?: string }).code || "unavailable"}`;
        diagnosticError = redactLogText(error);
      }
    }
    if (!value) {
      const outputs: string[] = [];
      try { outputs.push(await this.run("iptables", ["-S"])); } catch (error) {
        diagnostic = `iptables_${(error as { code?: string }).code || "unavailable"}`;
      }
      try { outputs.push(await this.run("ip6tables", ["-S"])); } catch (error) {
        diagnostic = `ip6tables_${(error as { code?: string }).code || diagnostic}`;
        diagnosticError = redactLogText(error);
      }
      value = parseIptablesAllowlist(outputs.join("\n"));
    }
    if (!value) {
      this.logger("firewall_allowlist_unavailable", {
        backend: "host",
        reason: diagnostic,
        error: diagnosticError || "No readable UFW, nftables, or iptables allowlist was exposed to node-bff",
      });
    }
    this.cache = { expiresAt: now + this.ttlMs, value };
    return value;
  }
}

function addresses(csv: string): (ip: string) => boolean {
  const set = new BlockList();
  for (const raw of csv.split(",")) {
    const ip = raw.trim();
    if (!ip) continue;
    if (!isIP(ip) || ip.includes("%")) throw new Error("invalid_operator_address");
    set.addAddress(ip, isIP(ip) === 6 ? "ipv6" : "ipv4");
  }
  return (ip: string) => !!isIP(ip) && !ip.includes("%") && set.check(ip, isIP(ip) === 6 ? "ipv6" : "ipv4");
}

function snapshotMatches(state: FirewallSnapshot, ip: string): boolean {
  if (state.unrestricted) return !!isIP(ip) && !ip.includes("%");
  const set = new BlockList();
  for (const rule of state.addresses) set.addSubnet(rule.address, rule.prefix, rule.family === 6 ? "ipv6" : "ipv4");
  return !!isIP(ip) && !ip.includes("%") && set.check(ip, isIP(ip) === 6 ? "ipv6" : "ipv4");
}

function requestAddress(req: Request, trustedProxy: (ip: string) => boolean): string {
  const peer = req.socket?.remoteAddress || "";
  return trustedProxy(peer) ? req.header("x-real-ip")?.trim() || "" : peer;
}

export interface AccessDecision {
  allowed: boolean;
  available: boolean;
  backend?: FirewallSnapshot["backend"];
}

export function buildAccessPolicy(reader: FirewallReader = new HostFirewallAllowlist(), proxies = process.env.SIFI_TRUSTED_PROXIES || "") {
  const trusted = addresses(proxies);
  return async (req: Request): Promise<AccessDecision> => {
    const state = await reader.read();
    if (!state) return { allowed: false, available: false };
    const ip = requestAddress(req, trusted);
    return { allowed: snapshotMatches(state, ip), available: true, backend: state.backend };
  };
}

const adminAccess = buildAccessPolicy();
export type SourceEnforcer = (req: Request, res: Response, role: string) => Promise<boolean>;

export function createSourceEnforcer(policy = adminAccess): SourceEnforcer {
  return async (req, res, role) => {
    if (role === "member") return true;
    const decision = await policy(req);
    if (decision.allowed) return true;
    res.locals.sourceDenied = true;
    if (!decision.available) {
      res.status(503).json({ error: "admin_network_unavailable" });
      return false;
    }
    res.status(403).json({ error: "admin_network_required" });
    return false;
  };
}

export const enforceSource = createSourceEnforcer();
