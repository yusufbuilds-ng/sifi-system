const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { signWebActionSignature, verifyWebActionSignature, verifySlackSignature } = require("../dist/webhookVerify.js");
const { redactLogText } = require("../dist/logRedact.js");

const SECRET = "test-webhook-secret-value-0123456789";
const BODY = JSON.stringify({ job_id: "job-1", tenant_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", text: "hello" });

test("web action HMAC signature verifies valid payload", () => {
  const sig = signWebActionSignature(SECRET, BODY);
  const expected = crypto.createHmac("sha256", SECRET).update(BODY).digest("hex");
  assert.equal(sig, expected);
  assert.equal(verifyWebActionSignature(SECRET, BODY, sig), true);
});

test("web action HMAC rejects tampered body and invalid signatures", () => {
  const sig = signWebActionSignature(SECRET, BODY);
  assert.equal(verifyWebActionSignature(SECRET, BODY + " ", sig), false);
  assert.equal(verifyWebActionSignature("wrong-secret", BODY, sig), false);
  assert.equal(verifyWebActionSignature(SECRET, BODY, "0".repeat(64)), false);
  assert.equal(verifyWebActionSignature(SECRET, BODY, sig.slice(0, 62)), false);
  assert.equal(verifyWebActionSignature(SECRET, BODY, "zz" + sig.slice(2)), false);
  assert.equal(verifyWebActionSignature(undefined, BODY, sig), false);
  assert.equal(verifyWebActionSignature(SECRET, BODY, undefined), false);
});

test("slack signature helper verifies valid and rejects stale/invalid", () => {
  const ts = String(Math.floor(Date.now() / 1000));
  const base = `v0:${ts}:${BODY}`;
  const sig = "v0=" + crypto.createHmac("sha256", SECRET).update(base).digest("hex");
  assert.equal(verifySlackSignature(SECRET, ts, Buffer.from(BODY), sig), true);
  assert.equal(verifySlackSignature(SECRET, "1", Buffer.from(BODY), sig), false);
  assert.equal(verifySlackSignature(SECRET, ts, Buffer.from(BODY + "x"), sig), false);
});

test("log redaction strips tokens, URLs, and password assignments", () => {
  process.env.WEB_ACTION_WEBHOOK_SECRET = SECRET;
  try {
    const raw = `err=${SECRET} postgres://u:pw@db.internal:5432/sifi rediss://:pass@redis:6379 ` +
      "Authorization: Bearer abc.def-ghi password=supersecret bot123456:AAH_botToken";
    const out = redactLogText(raw);
    assert.ok(!out.includes(SECRET));
    assert.ok(!out.includes("pw@db.internal"));
    assert.ok(!out.includes("pass@redis"));
    assert.ok(!out.includes("abc.def-ghi"));
    assert.ok(!out.includes("supersecret"));
    assert.ok(!out.includes("AAH_botToken"));
    assert.ok(out.includes("[REDACTED]"));
  } finally {
    delete process.env.WEB_ACTION_WEBHOOK_SECRET;
  }
});
