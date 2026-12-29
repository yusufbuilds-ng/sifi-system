import type { ChatQueryable } from "./chatRoutes.js";
import type { IdentityRequest } from "./identityAuth.js";
import { canAdmin } from "./rbac.js";

export async function consumeApproval(db: ChatQueryable, req: IdentityRequest,
  action: {action:string; args:Record<string,unknown>; destructive:boolean}) {
  const id = req.body?.approval_id;
  if (!canAdmin(req) || process.env.SIFI_BRIDGE_TENANT_ID !== req.tenantId ||
      action.destructive !== false || !["host.status","host.services","host.probe"].includes(action.action) ||
      Object.keys(action.args).length || typeof id !== "string" ||
      !/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(id)) return null;
  const result = await db.query("SELECT public.consume_beta_approval($1,$2,$3,$4,$5) AS approved",
    [id,req.tenantId,req.identity!.user_id,action.action,action.args]);
  return result.rows[0]?.approved === true ? id : null;
}
