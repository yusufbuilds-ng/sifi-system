import { BlockList, isIP } from "node:net";
import { promises as fs } from "node:fs";
import type { Request, Response } from "express";
import { redactLogText } from "./logRedact.js";

const FIREWALL_CACHE_TTL_MS = 10_000;
const DEFAULT_ALLOWLIST_PATH = "/run/sifi/firewall-allowlist.txt";
const DEFAULT_FALLBACK_PATHS = [DEFAULT_ALLOWLIST_PATH, "/etc/ufw/user.rules", "/etc/ufw/user6.rules"];

type AddressRule = { address: string; prefix: number; family: 4 | 6 };

export interface FirewallSnapshot {
  backend: "file" | "ufw";
  unrestricted: boolean;
  addresses: readonly AddressRule[];
}

export interface FirewallReader {
  read(): Promise<FirewallSnapshot | null>;
}

export type FirewallFileReader = (path: string) => Promise<string>;
type DiagnosticLogger = (event: string, details: Record<string, unknown>) => void;

const defaultFileReader: FirewallFileReader = async (path) => fs.readFile(path, {encoding: "utf8"});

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

function parseUfwRule(line: string): { rule: AddressRule | null; unrestricted: boolean } | null {
  if (!/^-A\s+ufw6?-user-input\b/i.test(line) || !/-j\s+ACCEPT\b/i.test(line)) return null;
  const source = line.match(/(?:^|\s)-s\s+(\S+)/i)?.[1];
  if (!source) return { rule: null, unrestricted: true };
  return { rule: parseRuleToken(source), unrestricted: false };
}

export function parseFirewallAllowlist(output: string): FirewallSnapshot {
  const rules: AddressRule[] = [];
  let unrestricted = false;
  let ufw = false;
  for (const line of output.split(/\r?\n/)) {
    const content = line.split("#", 1)[0].trim();
    if (!content) continue;
    const ufwRule = parseUfwRule(content);
    if (ufwRule) {
      ufw = true;
      unrestricted ||= ufwRule.unrestricted;
      if (ufwRule.rule) rules.push(ufwRule.rule);
      continue;
    }
    if (/^[\[{(]?\s*(?:anywhere(?:\s+\(v6\))?|0\.0\.0\.0\/0|::\/0)\s*[\]},;)]?$/i.test(content)) {
      unrestricted = true;
      continue;
    }
    const rule = parseRuleToken(content);
    if (rule) rules.push(rule);
  }
  return snapshot(ufw ? "ufw" : "file", rules, unrestricted);
}

export class HostFirewallAllowlist implements FirewallReader {
  private cache: { expiresAt: number; value: FirewallSnapshot | null } | null = null;
  private readonly ttlMs: number;
  private readonly paths: readonly string[];
  private readonly readFile: FirewallFileReader;
  private readonly logger: DiagnosticLogger;

  constructor(options: { path?: string; ttlMs?: number; readFile?: FirewallFileReader; logger?: DiagnosticLogger } = {}) {
    this.ttlMs = options.ttlMs ?? FIREWALL_CACHE_TTL_MS;
    const configuredPath = options.path ?? process.env.SIFI_FIREWALL_ALLOWLIST_FILE?.trim();
    this.paths = configuredPath ? [configuredPath] : DEFAULT_FALLBACK_PATHS;
    this.readFile = options.readFile ?? defaultFileReader;
    this.logger = options.logger ?? ((event, details) => console.warn(event, details));
  }

  async read(): Promise<FirewallSnapshot | null> {
    const now = Date.now();
    if (this.cache && this.cache.expiresAt > now) return this.cache.value;
    const snapshots: FirewallSnapshot[] = [];
    const errors: string[] = [];
    for (const path of this.paths) {
      try {
        snapshots.push(parseFirewallAllowlist(await this.readFile(path)));
      } catch (error) {
        errors.push(`${path}: ${redactLogText(error)}`);
      }
    }
    let value: FirewallSnapshot | null = null;
    if (snapshots.length > 0) {
      const addresses = snapshots.flatMap((item) => item.addresses);
      value = snapshot(
        snapshots.some((item) => item.backend === "ufw") ? "ufw" : "file",
        addresses,
        snapshots.some((item) => item.unrestricted),
      );
    } else {
      this.logger("firewall_allowlist_unavailable", {
        backend: "host",
        path: this.paths.map((path) => redactLogText(path)),
        reason: "allowlist_file_unreadable",
        error: errors.join(" | ") || "No firewall allowlist file was readable",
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
