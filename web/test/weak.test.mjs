import assert from "node:assert/strict";
import { test } from "node:test";
import { weakness } from "../src/weak.ts";

const weak = (...of) => weakness(...of) !== undefined;

test("warns about weak encryption in forms", () => {
  assert.match(weakness("backups.type", "ftp", {}).text, /^FTP sends .* Use SFTP/);
  assert.equal(weak("backups.type", "sftp", {}), false);
  assert.equal(weak("backups.type", "smb", { encrypt: "secrets" }), true);
  assert.equal(weak("backups.type", "smb", { encrypt: "everything" }), false);
  assert.equal(weak("interfaces.encryption", "compatible", { kind: "site" }), true); // the form for VPNs is flat
  assert.equal(weak("interfaces.encryption", undefined, { kind: "site" }), false);
  assert.equal(weakness("interfaces.encryption", undefined, { kind: "users" }).note, true);
  assert.equal(weakness("interfaces.encryption", "compatible", { kind: "site" }).note, false);
  assert.equal(weak("interfaces.encryption", "modern", { kind: "users" }), false);
  assert.equal(weak("interfaces.encryption", undefined, { kind: "wireguard" }), false);
  assert.equal(weak("interfaces.ipsec.encryption", "modern", {}), false);
  assert.equal(weak("interfaces.openvpn.ciphers", ["aes-256-gcm", "aes-256-cbc"], {}), true);
  assert.equal(weak("interfaces.wifi.security", "open", { "wifi.role": "access-point" }), true);
  assert.equal(weak("interfaces.wifi.security", undefined, { "wifi.role": "access-point" }), false);
  assert.equal(weak("controllers.key", "public", { type: "snmp" }), true);
  assert.equal(weak("controllers.key", "secret", { type: "unifi" }), false);
  assert.equal(weak("guestAccess.certificate", undefined, {}), true);
});

test("knows which load balancers send requests without encryption", () => {
  const pool = (address, config, more) => weakness("serverPools.serverTls", undefined, { name: "shop", servers: [{ address }], ...more }, config);
  const proxy = (mode) => ({ policies: [], reverseProxies: [{ name: "site", pool: "shop", mode }] });
  assert.equal(pool("192.168.1.5").note, true); // not used yet
  assert.equal(pool("192.168.1.5", proxy()).note, true);
  assert.equal(pool("203.0.113.5", proxy()).note, false);
  assert.equal(pool("203.0.113.5", proxy("tls-passthrough")), undefined);
  assert.equal(pool("203.0.113.5", { policies: [{ name: "db", sendTo: { pool: "shop" } }] }), undefined);
  assert.equal(pool("203.0.113.5", { policies: [{ name: "web", sendTo: { pool: "shop", mode: "http" } }] }).note, false);
  assert.equal(pool("192.168.1.5", undefined, { container: "shop" }), undefined);
  assert.equal(weakness("serverPools.serverTls", undefined, { name: "shop", servers: [{ address: "203.0.113.5", state: "off" }] }).note, true);
  assert.equal(weak("serverPools.serverTls", "verify", { name: "shop" }), false);
  assert.equal(weakness("portalApps.serverTls", undefined, { address: "nas.example.com" }).note, false);
  assert.equal(weak("portalApps.serverTls", undefined, { address: "192.168.1.5", kind: "vnc" }), false);
});

test("knows which hosts are on the internet", () => {
  const remote = (host, config) => weak("interfaces.tunnel.remote", host, { type: "gre" }, config);
  for (const host of ["8.8.8.8", "2001:4860:4860::8888", "branch.example.com", "[2001:4860:4860::8888]:53", "8.8.8.8:53"]) assert.equal(remote(host), true, host);
  for (const host of ["192.168.1.5", "172.20.0.1", "100.64.0.1", "fd00::1", "nas", "nas.home.arpa", ""]) assert.equal(remote(host), false, host);
  assert.equal(remote("far", { addresses: [{ name: "far", type: "static", values: ["198.51.100.9"] }] }), true);
  const ai = (address) => weak("aiGateway.providers.address", address, { type: "other" });
  assert.equal(ai("http://192.168.1.20:11434/v1"), false);
  assert.equal(ai("http://ai.example.com:8080/v1"), true);
  assert.equal(ai("https://ai.example.com/v1"), false);
});
