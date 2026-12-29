import type { RequestHandler } from "express";
import type { IdentityRequest } from "./identityAuth.js";

export function canAdmin(req: IdentityRequest): boolean {
  const actor = req.identity;
  return !!req.tenantId && !!actor?.user_id && (actor.provider === "dev" || actor.provider === "sso") &&
    (actor.role === "owner" || actor.role === "admin");
}

export const requireAdmin: RequestHandler = (req, res, next) => {
  if (!canAdmin(req)) return res.status(403).json({error: "admin_required"});
  next();
};

export const requireChat: RequestHandler = (req: IdentityRequest, res, next) => {
  const actor = req.identity;
  const scope = req.method === "GET" ? "chat:read" : "chat:write";
  if (!req.tenantId || !actor?.user_id || !["owner","admin","member"].includes(actor.role)
      || (actor.provider === "opaque" && !actor.scopes?.includes(scope))) {
    return res.status(403).json({error:"chat_forbidden"});
  }
  next();
};
