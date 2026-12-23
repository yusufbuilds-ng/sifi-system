import crypto from "node:crypto";

export function verifySlackSignature(
  signingSecret: string | undefined,
  timestampHeader: string | undefined,
  rawBody: Buffer,
  signatureHeader: string | undefined
): boolean {
  if (!signingSecret || !timestampHeader || !signatureHeader) return false;
  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts)) return false;
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - ts) > 300) return false;
  const base = `v0:${timestampHeader}:${rawBody.toString("utf8")}`;
  const computed = "v0=" + crypto.createHmac("sha256", signingSecret).update(base).digest("hex");
  const a = Buffer.from(computed);
  const b = Buffer.from(signatureHeader);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function signWebActionSignature(secret: string, rawBody: string | Buffer): string {
  return crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
}

export function verifyWebActionSignature(
  secret: string | undefined,
  rawBody: string | Buffer,
  signatureHex: string | undefined
): boolean {
  if (!secret || !signatureHex || !/^[0-9a-f]{64}$/i.test(signatureHex)) return false;
  const computed = signWebActionSignature(secret, rawBody);
  const a = Buffer.from(computed, "hex");
  const b = Buffer.from(signatureHex, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function verifyDiscordSignature(
  publicKeyHex: string | undefined,
  timestampHeader: string | undefined,
  rawBody: Buffer,
  signatureHex: string | undefined
): boolean {
  if (!publicKeyHex || !timestampHeader || !signatureHex) return false;
  try {
    const key = crypto.createPublicKey({
      key: Buffer.concat([
        Buffer.from("302a300506032b6570032100", "hex"),
        Buffer.from(publicKeyHex, "hex"),
      ]),
      format: "der",
      type: "spki",
    });
    const msg = Buffer.concat([Buffer.from(timestampHeader, "utf8"), rawBody]);
    return crypto.verify(null, msg, key, Buffer.from(signatureHex, "hex"));
  } catch {
    return false;
  }
}
