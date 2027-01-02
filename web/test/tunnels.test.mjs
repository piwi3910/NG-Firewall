import assert from "node:assert/strict";
import { test } from "node:test";
import { isMember, moveToZone, pageOfTunnel, publishes, readWireguard, serviceOf, sideOf } from "../src/tunnels.ts";

test("who starts the connection decides the page", () => {
  const interfaces = [
    { name: "vpn0", type: "wireguard", wireguard: { listenPort: 51820 } },
    { name: "out0", type: "wireguard", wireguard: {} },
    { name: "ike0", type: "ipsec", ipsec: { role: "users" } },
    { name: "site0", type: "ipsec", ipsec: { remoteAddress: "branch.example.com" } },
    { name: "site1", type: "ipsec", ipsec: { remoteId: "branch" } },
    { name: "ovpn0", type: "openvpn", openvpn: {} },
    { name: "ovpn1", type: "openvpn", openvpn: { role: "client" } },
    { name: "ts0", type: "tailscale" },
  ];
  assert.deepEqual(interfaces.map(sideOf), ["servers", "clients", "servers", "clients", "servers", "servers", "clients", undefined]);
  assert.deepEqual(interfaces.map((i) => pageOfTunnel({ interfaces }, i.name)), ["/vpn", "/vpn-clients", "/vpn", "/vpn-clients", "/vpn", "/vpn", "/vpn-clients", "/interfaces"]);
});

const file = `# from the provider
[Interface]
PrivateKey = cHJpdmF0ZQ==
Address = 10.2.0.2/32, fd00::2
DNS = 10.2.0.1
MTU = 1380

[Peer]
PublicKey = cHVibGlj
AllowedIPs = 0.0.0.0/0, ::/0
AllowedIPs = 10.20.3.9/20, 10.9.0.1
Endpoint = nl1.example.com:51820
PersistentKeepalive = 25
`;

test("reads a WireGuard file", () => {
  assert.deepEqual(readWireguard(file.replaceAll("\n", "\r\n")), {
    privateKey: "cHJpdmF0ZQ==", addresses: ["10.2.0.2/32", "fd00::2/128"], mtu: 1380,
    peers: [{ publicKey: "cHVibGlj", presharedKey: undefined, endpoint: "nl1.example.com:51820", networks: ["0.0.0.0/0", "::/0", "10.20.0.0/20", "10.9.0.1/32"], keepaliveSeconds: 25 }],
  });
});

test("says what is wrong with a file", () => {
  assert.throws(() => readWireguard("hello"), /not a WireGuard file/);
  assert.throws(() => readWireguard(file.replace(/PrivateKey.*/, "")), /private key/);
  assert.throws(() => readWireguard(file.replace(/Endpoint.*/, "")), /address to connect to/);
  assert.throws(() => readWireguard(file.split("[Peer]")[0]), /where to connect/);
});

test("names the service of a tunnel", () => {
  assert.equal(serviceOf({ tailscale: { serverUrl: "https://headscale.example.com" } }, "tailscale"), "Headscale");
  assert.equal(serviceOf({ tailscale: {} }, "tailscale"), "Tailscale");
  assert.deepEqual(["pangolin", "ngrok", "zerotier", "wireguard"].map((type) => [publishes({ type }), isMember({ type })]), [[true, false], [true, false], [false, true], [false, false]]);
});

test("puts an interface in one zone", () => {
  const c = { interfaces: [{ name: "cf0", type: "cloudflared" }], zones: [{ name: "a", interfaces: ["eth1", "old"] }] };
  moveToZone(c, "cf0", "b", "old");
  assert.deepEqual(c.zones, [{ name: "a", interfaces: ["eth1"] }, { name: "b", interfaces: ["cf0"], access: ["dns"] }]);
  moveToZone(c, "cf0", "");
  assert.deepEqual(c.zones[1].interfaces, []);
});
