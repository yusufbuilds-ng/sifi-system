const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  HostFirewallAllowlist,
  buildAccessPolicy,
  createSourceEnforcer,
  parseIptablesAllowlist,
  parseNftablesAllowlist,
  parseUfwAllowlist,
} = require("../dist/accessPolicy.js");

function request(remoteAddress, realIp = "") {
  return {
    socket: { remoteAddress },
    header(name) { return name.toLowerCase() === "x-real-ip" ? realIp : ""; },
  };
}

test("UFW allowlist matches IPv4 and IPv6 rules", async () => {
  const state = parseUfwAllowlist([
    "Status: active",
    "To                         Action      From",
    "22/tcp                     ALLOW IN    192.0.2.0/24",
    "443/tcp                    ALLOW IN    2001:db8:abcd::/48",
  ].join("\n"));
  assert.ok(state);
  const policy = buildAccessPolicy({ read: async () => state });
  assert.equal((await policy(request("192.0.2.42"))).allowed, true);
  assert.equal((await policy(request("2001:db8:abcd::42"))).allowed, true);
  assert.equal((await policy(request("198.51.100.10"))).allowed, false);
});

test("UFW forwarding trust uses the firewall allowlist, not app IP config", async () => {
  const state = parseUfwAllowlist("Status: active\n443/tcp ALLOW IN 2001:db8::/32\n");
  assert.ok(state);
  const policy = buildAccessPolicy({ read: async () => state }, "10.0.0.2");
  assert.equal((await policy(request("10.0.0.2", "2001:db8::5"))).allowed, true);
  assert.equal((await policy(request("10.0.0.3", "203.0.113.5"))).allowed, false);
});

test("nftables and iptables fallbacks parse IPv4 and IPv6 source rules", () => {
  const nft = parseNftablesAllowlist("ip saddr 192.0.2.0/24 tcp dport 443 accept\nip6 saddr 2001:db8::/32 accept");
  assert.equal(nft?.backend, "nftables");
  assert.equal(nft?.addresses.length, 2);
  const iptables = parseIptablesAllowlist("-A INPUT -s 192.0.2.1/32 -j ACCEPT\n-A INPUT -s 2001:db8::/32 -j ACCEPT");
  assert.equal(iptables?.backend, "iptables");
  assert.equal(iptables?.addresses.length, 2);
});

test("unreadable firewall state is explicit, cached, and logged", async () => {
  const diagnostics = [];
  const reader = new HostFirewallAllowlist({
    ttlMs: 1000,
    run: async () => { const error = new Error("permission denied"); error.code = "EACCES"; throw error; },
    logger: (event, details) => diagnostics.push({ event, details }),
  });
  assert.equal(await reader.read(), null);
  assert.equal(await reader.read(), null);
  assert.equal(diagnostics.length, 1);
  assert.equal(diagnostics[0].event, "firewall_allowlist_unavailable");
  assert.equal(diagnostics[0].details.backend, "host");
  assert.match(diagnostics[0].details.error, /permission denied/);
});

test("owner/admin requests fail explicitly when firewall access is unavailable, members remain unchanged", async () => {
  const guard = createSourceEnforcer(async () => ({ allowed: false, available: false }));
  const memberResponse = { locals: {}, status() { assert.fail("member should not be checked"); }, json() {} };
  assert.equal(await guard(request("192.0.2.1"), memberResponse, "member"), true);

  const ownerResponse = {
    locals: {},
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  assert.equal(await guard(request("192.0.2.1"), ownerResponse, "owner"), false);
  assert.equal(ownerResponse.statusCode, 503);
  assert.deepEqual(ownerResponse.body, { error: "admin_network_unavailable" });
  assert.equal(ownerResponse.locals.sourceDenied, true);
});
