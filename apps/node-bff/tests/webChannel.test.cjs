const test = require("node:test");
const assert = require("node:assert/strict");
const {
  resolveActiveWebChannelConnection,
  webChannelId,
  webIdentity,
} = require("../dist/webChannel.js");

const TENANT = "2260b103-384b-490e-8fec-75a50f797fdd";
const ACTIVE = "a74e4268-d005-53ab-844f-391bf4d39954";
const STALE = "b83a518b-24de-4536-a2f2-183ae626a1a9";

function makeClient(handler) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      return handler(sql, params, calls.length);
    },
  };
}

test("webIdentity and webChannelId are deterministic per tenant", () => {
  assert.notEqual(webIdentity(TENANT,"a"),webIdentity(TENANT,"b"));
  assert.throws(()=>webIdentity(TENANT));
  assert.match(webChannelId(TENANT), /^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(webChannelId(TENANT), webChannelId(TENANT.toUpperCase()));
});

test("stale hint is ignored and verified active web connection is returned", async () => {
  const client = makeClient((sql) => {
    if (sql.includes("WHERE id = $1::uuid")) return { rows: [] };
    return { rows: [{ id: ACTIVE }] };
  });
  const result = await resolveActiveWebChannelConnection(client, TENANT, STALE);
  assert.equal(result, ACTIVE);
  assert.equal(client.calls.length, 2);
  assert.deepEqual(client.calls[0].params, [STALE, TENANT]);
});

test("revoked web connection is reactivated before enqueue", async () => {
  const client = makeClient((sql, params, n) => {
    if (n === 1 && sql.includes("WHERE id = $1::uuid")) return { rows: [] };
    if (n === 2 && sql.includes("external_id = $2")) return { rows: [] };
    if (n === 3 && sql.includes("UPDATE public.channel_connections")) return { rows: [{ id: ACTIVE }] };
    return { rows: [{ id: ACTIVE }] };
  });
  const result = await resolveActiveWebChannelConnection(client, TENANT, STALE);
  assert.equal(result, ACTIVE);
  assert.ok(client.calls.some((c) => c.sql.trim().startsWith("UPDATE public.channel_connections")));
});

test("missing web connection is created and verified", async () => {
  const client = makeClient((sql, params, n) => {
    if (n <= 3) return { rows: [] };
    return { rows: [{ id: webChannelId(TENANT) }] };
  });
  const result = await resolveActiveWebChannelConnection(client, TENANT);
  assert.equal(result, webChannelId(TENANT));
  assert.ok(client.calls.some((c) => c.sql.trim().startsWith("INSERT INTO public.channel_connections")));
  assert.ok(client.calls[client.calls.length - 1].sql.trim().startsWith("SELECT"));
});

test("returns null when no active web connection can be verified", async () => {
  const client = makeClient((sql) => {
    if (sql.startsWith("UPDATE")) return { rows: [] };
    return { rows: [] };
  });
  const result = await resolveActiveWebChannelConnection(client, TENANT, STALE);
  assert.equal(result, null);
});
