import assert from "node:assert/strict";
import { test } from "node:test";
import { propose } from "../src/propose.ts";

const config = {
  interfaces: [{ name: "bridge1" }, { name: "vlan20" }],
  zones: [{ name: "lan", interfaces: [] }],
  addresses: [{ name: "host-192-168-1-10" }],
  subnets: [{ name: "office" }],
  policies: [],
  groups: [{ name: "anna" }],
  devices: [{ name: "nas", addresses: ["192.168.1.20"], macs: ["AA:BB:CC:00:11:22"] }],
};
const check = (of, cases) =>
  test(of, () => {
    for (const [item, name] of cases) assert.equal(propose(of, item, config), name, JSON.stringify(item));
  });

check("policies", [
  [{ from: "", to: "", action: "allow" }, "policy1"],
  [{ from: "lan", to: "internet", action: "allow" }, "lan-to-internet"],
  [{ from: "lan", to: "internet", action: "allow", services: ["https"] }, "lan-to-internet-https"],
  [{ from: "lan", to: "internet", action: "deny", sources: ["kids"], apps: ["tiktok"] }, "block-kids-to-internet-tiktok"],
  [{ from: "lan", to: "internet", action: "deny", sources: ["Kids_tablets"], apps: ["tiktok", "youtube", "twitch"], during: ["night"] }, "block-kids-internet-tiktok"],
  [{ from: "kids", to: "internet", action: "allow", during: ["weekend"] }, "kids-to-internet-weekend"],
  [{ from: "internet", to: "dmz", action: "allow", services: ["https"], "sendTo.pool": "shop" }, "internet-to-shop-https"],
  [{ from: "internet", to: "", action: "allow", sendTo: { address: "192.168.1.20" } }, "internet-to-host-192-168-1-20"],
  [{ from: "", to: "", action: "continue", log: true, services: ["ssh"] }, "log-ssh"],
  [{ from: "lan", to: "internet", action: "continue", bandwidth: "slow" }, "limit-lan-to-internet"],
]);
check("addresses", [
  [{ type: "static" }, "object1"],
  [{ type: "static", values: ["192.168.1.10"] }, "host-192-168-1-10-2"],
  [{ type: "static", values: ["192.168.1.20/32"] }, "nas"],
  [{ type: "static", values: ["10.0.0.0/8"] }, "net-10-0-0-0-8"],
  [{ type: "static", values: ["2001:db8::/32"] }, "net-2001-db8-32"],
  [{ type: "group", members: ["office"] }, "office-group"],
  [{ type: "dns", values: ["www.example.com"] }, "www-example-com"],
  [{ type: "device", kinds: ["phone"], systems: ["android"] }, "android-phones"],
  [{ type: "country", countries: ["NL", "CI"] }, "netherlands-cote-divoire"],
  [{ type: "zone", zones: ["lan"] }, "lan-zone"],
]);
check("services", [
  [{ protocol: "tcp" }, "service1"],
  [{ protocol: "tcp", ports: ["8000-8100"] }, "tcp-8000-8100"],
  [{ protocol: "group", members: ["http"] }, "http-group"],
]);
check("interfaces", [
  [{ type: "vlan", vlanId: 20 }, "vlan20-2"],
  [{ type: "bridge" }, "bridge2"],
  [{ type: "ethernet" }, ""],
  [{ kind: "site", remoteAddress: "amsterdam-office.example.com" }, "to-amsterdam"],
]);
check("timeRanges", [
  [{ periods: [{ name: "times", days: [], start: "", end: "" }] }, "time1"],
  [{ periods: [{ days: ["monday", "tuesday", "wednesday", "thursday", "friday"], start: "08:00", end: "17:00" }] }, "weekdays-0800-1700"],
  [{ periods: [{ weeks: ["third"], days: ["friday"] }] }, "third-friday"],
]);
// Secrets in an address must not end up in a name.
check("actions", [[{ type: "webhook", url: "https://user:pw@hooks.example.com/T0/secret?key=1" }, "call-hooks-example-com"]]);
check("containers", [[{ image: "docker.io/library/my_app:1.29@sha256:00" }, "my-app"]]);
check("aiGateway.models", [[{ targets: [{ provider: "", model: "" }] }, ""], [{ targets: [{ provider: "a", model: "org/Model-1.5" }] }, "org/Model-1.5"]]);
check("users", [[{ email: "anna@example.com" }, "anna-2"]]);
check("ruleSets", [[{ description: "For all offices" }, "rules1"]]);

check("zones", [[{}, "zone1"], [{ interfaces: ["vlan20"] }, "vlan20"]]);
check("groups", [[{}, "group1"], [{ members: ["anna"] }, "anna-group"], [{ role: "operator" }, "operators"], [{ access: ["vpn"] }, "vpn-users"]]);
check("users.tokens", [[{ approval: true }, "key1"], [{ description: "Terraform" }, "terraform"], [{ sections: ["policies"], role: "viewer" }, "policies-viewer-key"]]);
check("users.sshKeys", [[{ key: "ssh-ed25519 AAAA anna@laptop" }, "laptop"], [{ key: "ssh-ed25519 AAAA" }, "ed25519-key"], [{ key: "ssh-rsa AAAA" }, "rsa-key"], [{ key: "ecdsa-sha2-nistp256 AAAA" }, "ecdsa-key"], [{ key: "" }, "key1"]]);
check("reverseProxies.routes", [[{}, "route1"], [{ path: "/api/" }, "api"], [{ action: "redirect", path: "/old" }, "redirect-old"], [{ percent: 10 }, "n-10-percent"]]);
check("serverPools.servers", [[{ address: "", port: 80 }, "server1"], [{ address: "192.168.1.20" }, "nas"], [{ address: "web.example.com" }, "web-example-com"]]);
check("dhcp.reservations", [[{}, "device1"], [{ mac: "aa-bb-cc-00-11-22" }, "nas"], [{ mac: "02:00:00:aa:bb:cc" }, "device-aabbcc"]]);
check("dns.encryptedForwarders", [[{}, ""], [{ addresses: ["9.9.9.9"] }, "dns.quad9.net"]]);
check("virtualMachines.disks", [[{ sizeGb: 20 }, "disk1"]]);
check("projects", [
  [{ text: "" }, "project1"],
  [{ text: "name: Wiki\nservices:\n  web:\n    image: x" }, "wiki"],
  [{ text: "services:\n  # main\n  web:\n    image: x" }, "web"],
  [{ chart: "oci://registry-1.docker.io/bitnamicharts/redis" }, "redis"],
  [{ archive: "grafana-8.5.1.tgz" }, "grafana"],
]);

test("every suggestion is a name that the firewall takes", () => {
  const long = "a-very-long-name-of-something-1";
  for (const of of ["policies", "addresses", "monitors", "schedules", "backups", "aiGateway.rules", "tagging", "watchdog.rules"])
    for (const word of [long, "7zip", "Zoë's _x_", "日本"]) {
      const item = { from: word, to: word, type: "group", members: [word, word], target: word, actions: [word], url: word, promptClasses: [word], targets: [word], tag: word, check: "monitor", monitor: word, sources: [word], services: [word, word] };
      const first = propose(of, item, config);
      for (const name of [first, propose(of, item, config, [first])]) if (name) assert.match(name, /^[A-Za-z][A-Za-z0-9_-]{0,30}$/, of);
    }
});
