import crypto from "node:crypto";

export interface EncryptedSecret {
  ivHex: string;
  tagHex: string;
  ciphertextHex: string;
}

export function hashLinkToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken, "utf8").digest("hex");
}

function buildAad(tenantId: string, connectionId: string, channelType: string): Buffer {
  return Buffer.from(`${tenantId}:${connectionId}:${channelType}`, "utf8");
}

function parseKey(keyHex: string): Buffer {
  const key = Buffer.from(keyHex, "hex");
  if (key.length !== 32) {
    throw new Error("CHANNEL_CREDENTIALS_KEY must be a 32-byte hex string");
  }
  return key;
}

export function encryptChannelSecret(
  plaintext: string,
  keyHex: string,
  tenantId: string,
  connectionId: string,
  channelType = "telegram"
): EncryptedSecret {
  const key = parseKey(keyHex);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(buildAad(tenantId, connectionId, channelType));
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ivHex: iv.toString("hex"),
    tagHex: tag.toString("hex"),
    ciphertextHex: encrypted.toString("hex"),
  };
}

export function decryptChannelSecret(
  payload: EncryptedSecret,
  keyHex: string,
  tenantId: string,
  connectionId: string,
  channelType = "telegram"
): string {
  const key = parseKey(keyHex);
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(payload.ivHex, "hex")
  );
  decipher.setAAD(buildAad(tenantId, connectionId, channelType));
  decipher.setAuthTag(Buffer.from(payload.tagHex, "hex"));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(payload.ciphertextHex, "hex")),
    decipher.final(),
  ]);
  return decrypted.toString("utf8");
}

export function sanitizeTelegramError(status: number, rawBody: string): string {
  const withoutTokens = rawBody.replace(/bot\d{6,}:[A-Za-z0-9_-]{20,}/g, "bot<redacted>");
  try {
    const parsed = JSON.parse(withoutTokens) as { description?: unknown };
    if (typeof parsed.description === "string" && parsed.description.length > 0) {
      return `status=${status} description=${parsed.description}`;
    }
  } catch {
    // Non-JSON response body
  }
  return `status=${status} body=${withoutTokens.slice(0, 180)}`;
}
