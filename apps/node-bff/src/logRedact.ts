const SECRET_ENV_NAMES = [
  "WEB_ACTION_WEBHOOK_SECRET",
  "SESSION_SIGNING_SECRET",
  "CHANNEL_CREDENTIALS_KEY",
  "TELEGRAM_WEBHOOK_SECRET",
  "TELEGRAM_BOT_TOKEN",
  "GROQ_API_KEY",
  "LLM_API_KEY",
  "DATABASE_URL",
  "REDIS_URL",
] as const;

export function redactLogText(value: unknown): string {
  let text = typeof value === "string" ? value : value instanceof Error ? value.message : String(value ?? "");
  if (!text) return "";

  for (const name of SECRET_ENV_NAMES) {
    const secret = process.env[name]?.trim();
    if (secret && secret.length >= 8) {
      text = text.split(secret).join("[REDACTED]");
    }
  }

  text = text
    .replace(/Bearer\s+[A-Za-z0-9._\-]+/gi, "Bearer [REDACTED]")
    .replace(/\b(?:postgres(?:ql)?|rediss?):\/\/[^\s"'<>]+/gi, "[REDACTED_URL]")
    .replace(/\b(bot)\d+:[A-Za-z0-9_-]+/g, "$1[REDACTED]")
    .replace(/\b(?:sk|gsk)_[A-Za-z0-9_\-]{8,}/g, "[REDACTED_KEY]")
    .replace(/\bsifi_(?:tok|enroll|host)_[A-Za-z0-9_-]+/g, "[REDACTED_TOKEN]")
    .replace(/\b(sha256|token_hash|hash)\s*[:=]\s*[a-f0-9]{64}/gi, "$1=[REDACTED_HASH]")
    .replace(/\b(password|passwd|pwd|secret|token|api[_-]?key)\s*=\s*[^\s;,'"]+/gi, "$1=[REDACTED]");

  return text;
}
