const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  HostFirewallAllowlist,
  buildAccessPolicy,
  createSourceEnforcer,
  parseFirewallAllowlist,
} = require("../dist/accessPolicy.js");

function request(remoteAddress, realIp = "") {
  return {
    socket: { remoteAddress },
    header(name) { return name.toLowerCase() === "x-real-ip" ? realIp : ""; },
  };
}

test("plain-text allowlist matches IPv4, IPv6, and CIDR entries", async () => {
  const state = parseFirewallAllowlist([
    "# host firewall snapshot",
    "192.0.2.0/24",
    "2001:db8:abcd::/48",
  ].join("\n"));
  assert.ok(state);
  assert.equal(state.backend, "file");
  const policy = buildAccessPolicy({ read: async () => state });
  assert.equal((await policy(request("192.0.2.42"))).allowed, true);
  assert.equal((await policy(request("2001:db8:abcd::42"))).allowed, true);
  assert.equal((await policy(request("198.51.100.10"))).allowed, false);
});

test("UFW user.rules and user6.rules entries are parsed and proxy forwarding is bounded", async () => {
  const state = parseFirewallAllowlist([
    "# ufw user rules",
    "-A ufw-user-input -s 192.0.2.0/24 -j ACCEPT",
    "-A ufw6-user-input -s 2001:db8::/32 -j ACCEPT",
  ].join("\n"));
  assert.ok(state);
  assert.equal(state.backend, "ufw");
  const policy = buildAccessPolicy({ read: async () => state }, "10.0.0.2");
  assert.equal((await policy(request("10.0.0.2", "2001:db8::5"))).allowed, true);
  assert.equal((await policy(request("10.0.0.2", "198.51.100.5"))).allowed, false);
  assert.equal((await policy(request("10.0.0.3", "203.0.113.5"))).allowed, false);
});

test("file reader uses the configured path and caches the snapshot", async () => {
  const reads = [];
  const reader = new HostFirewallAllowlist({
    path: "/run/sifi/firewall-allowlist.txt",
    readFile: async (path) => { reads.push(path); return "192.0.2.10"; },
  });
  assert.equal((await reader.read()).addresses.length, 1);
  assert.equal((await reader.read()).addresses.length, 1);
  assert.deepEqual(reads, ["/run/sifi/firewall-allowlist.txt"]);
});

test("unreadable firewall state is explicit, cached, and logged", async () => {
  const diagnostics = [];
  const reader = new HostFirewallAllowlist({
    path: "/run/sifi/missing-firewall.txt",
    ttlMs: 1000,
    readFile: async () => { const error = new Error("permission denied"); error.code = "EACCES"; throw error; },
    logger: (event, details) => diagnostics.push({ event, details }),
  });
  assert.equal(await reader.read(), null);
  assert.equal(await reader.read(), null);
  assert.equal(diagnostics.length, 1);
  assert.equal(diagnostics[0].event, "firewall_allowlist_unavailable");
  assert.equal(diagnostics[0].details.backend, "host");
  assert.equal(diagnostics[0].details.reason, "allowlist_file_unreadable");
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
