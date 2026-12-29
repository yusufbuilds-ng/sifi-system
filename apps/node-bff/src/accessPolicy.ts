import { BlockList, isIP } from "node:net";
import type { Request, Response } from "express";

// The operator supplies exact addresses at process startup. No request path
// receives a reference to the sets, a file handle or a policy update method.
function addresses(csv: string) {
  const set = new BlockList();
  for (const raw of csv.split(",")) {
    const ip = raw.trim();
    if (!ip) continue;
    if (!isIP(ip) || ip.includes("%")) throw new Error("invalid_operator_address");
    set.addAddress(ip, isIP(ip) === 6 ? "ipv6" : "ipv4");
  }
  return (ip: string) => !!isIP(ip) && !ip.includes("%") && set.check(ip, isIP(ip) === 6 ? "ipv6" : "ipv4");
}

export function buildAccessPolicy(admins: string, proxies: string) {
  const allowed = addresses(admins);
  const trusted = addresses(proxies);
  return (req: Request) => {
    const peer = req.socket?.remoteAddress || "";
    // Only the configured last hop may supply a single overwritten client IP.
    const ip = trusted(peer) ? req.header("x-real-ip")?.trim() || "" : peer;
    return allowed(ip);
  };
}

export const adminAccess = buildAccessPolicy(process.env.SIFI_ADMIN_IPS || "", process.env.SIFI_TRUSTED_PROXIES || "");

export function enforceSource(req: Request, res: Response, role: string) {
  if (role === "member" || adminAccess(req)) return true;
  res.locals.sourceDenied = true;
  res.status(403).json({error: "admin_network_required"});
  return false;
}
