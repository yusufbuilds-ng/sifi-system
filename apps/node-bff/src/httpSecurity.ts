import crypto from "node:crypto";
import type { Express, NextFunction, Request, Response } from "express";
import { redactLogText } from "./logRedact.js";

export function newRequestId(): string {
  return crypto.randomBytes(8).toString("hex");
}

export function getRequestId(res: Response): string {
  return String(res.getHeader("x-request-id") || "");
}

export function applySecurityHeaders(_req: Request, res: Response, next: NextFunction): void {
  const requestId = newRequestId();
  res.setHeader("x-request-id", requestId);
  res.setHeader("x-content-type-options", "nosniff");
  res.setHeader("referrer-policy", "strict-origin-when-cross-origin");
  res.setHeader("x-frame-options", "DENY");
  res.setHeader("server", "Sifi");
  res.removeHeader("x-powered-by");
  next();
}

export function safeErrorResponse(
  res: Response,
  status: number,
  code: string,
  err?: unknown
): void {
  const requestId = getRequestId(res);
  const body: Record<string, unknown> = {
    ok: false,
    error: code,
    message: status >= 500 ? "An unexpected error occurred." : "Request could not be completed.",
  };
  if (status >= 500 && requestId) body.request_id = requestId;
  if (status >= 500 && err !== undefined) {
    console.error("[node-bff] safe_error", { request_id: requestId, detail: redactLogText(err).slice(0, 300) });
  }
  res.status(status).json(body);
}

export function installApiNotFound(app: Express): void {
  app.use((req, res) => {
    if (req.path === "/api" || req.path.startsWith("/api/")) {
      return res.status(404).json({ ok: false, error: "not_found", message: "Not found." });
    }
    return res.status(404).json({ ok: false, error: "not_found", message: "Not found." });
  });
}

export function installErrorHandler(app: Express): void {
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (res.headersSent) return;
    safeErrorResponse(res, 500, "internal_error", err);
  });
}
