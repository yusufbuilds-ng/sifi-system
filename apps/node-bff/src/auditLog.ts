import type { RequestHandler } from "express";
import type { IdentityRequest } from "./identityAuth.js";
import {getTokenPool, type TokenQueryable} from "./opaqueTokens.js";
import { redactLogText } from "./logRedact.js";

type Event = "source_denied"| "auth"|"chat"|"action"|"telegram"|"access"|"quota";
// Never serialize request bodies, headers, URL parameters or exception text.
export function createAuditLog(db?: TokenQueryable): RequestHandler {
  return (req:IdentityRequest,res,next) => {
    let recorded = false;
    function record(status:number) {
      if (recorded) return;
      recorded = true;
      const path = req.originalUrl.split("?")[0];
      const event:Event = res.locals.sourceDenied ? "source_denied" : status === 429 ? "quota" : res.locals.action ? "action"
        : path.startsWith("/api/auth/") ? "auth" : path.startsWith("/api/chat") ? "chat"
        : path === "/webhooks/telegram" ? "telegram" : "access";
      // Unauthenticated source denials intentionally have null tenant and user IDs.
      // security_events permits both columns to be null for this edge of the request lifecycle.
      const fields = [req.tenantId ?? res.locals.tenantId ?? null,
        req.identity?.user_id ?? res.locals.userId ?? null, event, res.locals.auditOutcome ?? status];
      void Promise.resolve().then(()=> (db || getTokenPool()).query(
        "INSERT INTO public.security_events(tenant_id,user_id,event,outcome) VALUES($1,$2,$3,$4)",fields
      )).catch((err: unknown)=>console.error("security_event_write_failed", event, status, redactLogText(err)));
    }
    res.once("finish",()=>record(res.statusCode));
    res.once("close",()=>record(res.writableFinished ? res.statusCode : 499));
    next();
  };
}

export const auditLog = createAuditLog();
