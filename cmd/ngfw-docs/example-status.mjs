// What the pictures show of a firewall in use, because the service that they are
// taken from has no traffic. The addresses are from networks meant for examples.
const ago = (minutes) => new Date(Date.now() - minutes * 60000).toISOString();
const day = 24 * 60;

/** A line that looks like traffic, between two values. The same every time. */
const wave = (n, from, to, seed = 1) => Array.from({ length: n }, (_, i) => from + (to - from) * (0.5 + 0.28 * Math.sin(i / 23 + seed) + 0.14 * Math.sin(i / 5 + 2 * seed) + 0.08 * Math.sin(i * 1.7 + seed)));
const used = (names) => names.map(([key, gigabytes, name], i) => ({ key, name, receivedBytes: gigabytes * 0.93e9, sentBytes: gigabytes * (0.07 + i * 0.001) * 1e9 }));

export const status = {
  "/status/history": () => {
    const n = 360;
    return {
      from: ago(60), stepSeconds: 10,
      interfaces: [
        { name: "eth0", receive: wave(n, 8e6, 310e6), send: wave(n, 2e6, 31e6, 3) },
        { name: "eth1", receive: wave(n, 2e6, 31e6, 3), send: wave(n, 8e6, 310e6) },
      ],
      machine: { processor: wave(n, 6, 31, 2), memory: wave(n, 22, 24, 4), connections: wave(n, 310, 520, 5), temperature: wave(n, 46, 55, 2) },
      log: { allowed: wave(n, 18, 64, 6), blocked: wave(n, 1, 14, 7), alerts: wave(n, 0, 0.3, 8) },
    };
  },
  "/status/hardware": () => ({
    time: ago(0), problems: [],
    machine: { vendor: "Example", product: "Firewall Box 4", serial: "EX-20417", board: "EB-4", firmware: "1.12", firmwareDate: "03/14/2026", kernel: "6.12.57+deb13-amd64", secureBoot: true, virtual: false },
    processor: {
      model: "Example Processor N4", sockets: 1, cores: 4, load: [0.32, 0.41, 0.38], percent: 17.4, programs: 7.1, system: 3.2, network: 7.1, waiting: 0.1, megahertz: 2430, maxMegahertz: 3600, throttled: 0, dropped: 0,
      threads: [22, 14, 19, 15].map((percent, number) => ({ number, percent, network: percent * 0.4, megahertz: 2300 + 90 * number })),
    },
    memory: { total: 8.2e9, used: 1.9e9, cache: 3.1e9, free: 3.2e9, swapTotal: 0, swapUsed: 0, corrected: 0, uncorrected: 0, modules: [{ slot: "DIMM 0", size: 8 * 2 ** 30, type: "DDR5", megatransfers: 4800, vendor: "Example", part: "EM8G48" }] },
    temperatures: [
      { name: "Processor, Package id 0", of: "processor", celsius: 51, limit: 97, hot: false },
      { name: "Drive nvme0n1", of: "drive", celsius: 43.9, limit: 81.8, hot: false },
      { name: "Module in eth3", of: "port", celsius: 46.2, limit: 75, hot: false },
      { name: "Mainboard, SYSTIN", of: "board", celsius: 38, hot: false },
    ],
    fans: [{ name: "Fan 1", rpm: 1240, stopped: false }, { name: "Fan 2", rpm: 980, stopped: false }],
    readings: [{ name: "Processor", unit: "watt", value: 9.4 }],
    fileSystems: [
      { path: "/", device: "nvme0n1p2", type: "ext4", size: 6.1e9, used: 2.4e9 },
      { path: "/var/lib/ngfw", device: "nvme0n1p4", type: "ext4", size: 1e9, used: 0.05e9 },
      { path: "/var/log", device: "nvme0n1p5", type: "btrfs", size: 238e9, used: 21e9 },
    ],
    drives: [{ name: "nvme0n1", kind: "nvme", model: "Example SSD 256GB", serial: "EX256-0001", firmware: "2B1Q", size: 256060514304, readBytesPerSecond: 0, writeBytesPerSecond: 81920, busyPercent: 0.4, health: "good", reasons: [], celsius: 43.9, wearPercent: 3, sparePercent: 100, hours: 4210, starts: 18, writtenBytes: 6.4e12, errors: 0, checked: ago(12) }],
    ports: [
      { name: "eth0", mac: "02:00:00:00:00:01", up: true, megabits: 1000, halfDuplex: false, vendor: "Intel", model: "Ethernet Controller I226-V", driver: "igc", firmware: "2017:888d", slot: "5.0 GT/s x1", slotMax: "5.0 GT/s x1", queues: 4, receiveBitsPerSecond: 186e6, sendBitsPerSecond: 14e6, receivePacketsPerSecond: 16900, sendPacketsPerSecond: 8200, received: 612e6, sent: 301e6, damaged: 0, missed: 0, dropped: 214, linkLosses: 1 },
      { name: "eth1", mac: "02:00:00:00:00:02", up: true, megabits: 1000, halfDuplex: false, vendor: "Intel", model: "Ethernet Controller I226-V", driver: "igc", firmware: "2017:888d", slot: "5.0 GT/s x1", slotMax: "5.0 GT/s x1", queues: 4, receiveBitsPerSecond: 14e6, sendBitsPerSecond: 186e6, receivePacketsPerSecond: 8300, sendPacketsPerSecond: 17000, received: 309e6, sent: 618e6, damaged: 3, missed: 0, dropped: 1822, linkLosses: 2 },
      { name: "eth2", mac: "02:00:00:00:00:03", up: false, vendor: "Intel", model: "Ethernet Controller I226-V", driver: "igc", firmware: "2017:888d", slot: "5.0 GT/s x1", slotMax: "5.0 GT/s x1", queues: 4, receiveBitsPerSecond: 0, sendBitsPerSecond: 0, receivePacketsPerSecond: 0, sendPacketsPerSecond: 0, received: 0, sent: 0, damaged: 0, missed: 0, dropped: 0, linkLosses: 0 },
      { name: "eth3", mac: "02:00:00:00:00:04", up: true, megabits: 10000, halfDuplex: false, vendor: "Intel", model: "Ethernet Controller X710 for 10GbE SFP+", driver: "i40e", firmware: "9.20", slot: "8.0 GT/s x4", slotMax: "8.0 GT/s x8", queues: 4, receiveBitsPerSecond: 2.1e6, sendBitsPerSecond: 1.4e6, receivePacketsPerSecond: 410, sendPacketsPerSecond: 380, received: 18e6, sent: 17e6, damaged: 0, missed: 0, dropped: 12, linkLosses: 0, module: { vendor: "Example Optics", part: "SFP-10G-SR", serial: "EO7731", celsius: 46.2, volts: 3.29, receiveDbm: -2.8, sendDbm: -2.3, receiveLowDbm: -13.9 } },
    ],
    processes: [
      { name: "ngfwd", count: 1, percent: 2.1, memory: 188e6 },
      { name: "Linux", count: 142, percent: 1.4, memory: 0 },
      { name: "unbound", count: 1, percent: 0.3, memory: 61e6 },
      { name: "chronyd", count: 2, percent: 0, memory: 6e6 },
    ],
  }),
  "/status/hardware/history": () => {
    const n = 360;
    const s = (kind, name, ...w) => ({ kind, name, values: wave(n, ...w) });
    return {
      from: ago(60), stepSeconds: 10,
      series: [
        s("processor", "all", 6, 31, 2), s("processor", "network", 2, 12, 2), s("memory", "used", 22, 24, 4),
        s("temperature", "Processor, Package id 0", 46, 55, 2), s("temperature", "Drive nvme0n1", 42, 45, 3), s("temperature", "Module in eth3", 45, 47, 5), s("temperature", "Mainboard, SYSTIN", 37, 39, 6),
        s("fan", "Fan 1", 1150, 1320, 2), s("fan", "Fan 2", 940, 1010, 3), s("power", "Processor", 7, 13, 2),
        s("read", "nvme0n1", 0, 40e3, 7), s("write", "nvme0n1", 20e3, 260e3, 8),
        s("packets", "eth0", 4e3, 31e3, 1), s("packets", "eth1", 4e3, 31e3, 1), s("packets", "eth3", 200, 900, 4),
      ],
    };
  },
  "/status/usage": {
    devices: used([["192.168.1.20", 18.4, "laptop"], ["192.168.1.31", 11.2, "television"], ["192.168.1.10", 6.9, "nas"], ["192.168.1.44", 2.8, "phone"], ["192.168.1.52", 0.9]]),
    apps: used([["youtube", 14.1], ["netflix", 9.6], ["tcp 443", 7.7], ["whatsapp", 1.9], ["udp 443", 1.2], ["dns", 0.1]]),
    destinations: used([["203.0.113.80", 12.6], ["203.0.113.17", 8.8], ["203.0.113.5", 6.1], ["203.0.113.40", 1.7], ["2001:db8:40::1", 0.8]]),
  },
  "/events/summary": () => ({
    total: 1284, from: ago(60), stepSeconds: 60,
    bars: Array.from({ length: 60 }, (_, i) => ({ allowed: 14 + ((i * 7) % 11), blocked: 2 + ((i * 5) % 7), other: i % 17 ? 0 : 1 })),
    top: [
      { field: "action", values: [{ value: "allow", count: 1012 }, { value: "deny", count: 241 }, { value: "block", count: 24 }, { value: "alert", count: 7 }] },
      { field: "source", values: [{ value: "192.168.1.20", count: 604 }, { value: "192.168.1.31", count: 377 }, { value: "203.0.113.66", count: 91 }] },
      { field: "destination", values: [{ value: "203.0.113.80", count: 512 }, { value: "203.0.113.17", count: 311 }, { value: "198.51.100.10", count: 241 }] },
      { field: "port", values: [{ value: "443", count: 899 }, { value: "53", count: 110 }, { value: "22", count: 64 }] },
      { field: "app", values: [{ value: "youtube", count: 402 }, { value: "web", count: 298 }] },
      { field: "policy", values: [{ value: "inside-to-internet", count: 921 }, { value: "none", count: 241 }, { value: "guest-web", count: 91 }] },
    ],
  }),
  "/status": () => ({
    hostname: "ngfw", softwareVersion: "0.1.0", architecture: "amd64", uptimeSeconds: 1036800, cpuCount: 4, load: 0.32, memoryTotal: 8.2e9, memoryUsed: 1.9e9, connections: 412, connectionsMax: 262144,
    version: { version: 12, time: ago(2 * day), user: "admin", comment: "Guest network", current: true },
  }),
  "/status/interfaces": [
    { name: "eth0", mac: "02:00:00:00:00:01", up: true, speedMbps: 1000, addresses: ["198.51.100.10/24"], rxBytes: 842e9, txBytes: 96e9 },
    { name: "eth1", mac: "02:00:00:00:00:02", up: true, speedMbps: 1000, addresses: ["192.168.1.1/24", "2001:db8:10::1/64"], rxBytes: 98e9, txBytes: 851e9 },
    { name: "eth2", mac: "02:00:00:00:00:03", up: false, addresses: [], rxBytes: 0, txBytes: 0 },
  ],
  "/status/policies": [
    { name: "inside-to-internet", matches: 48210 },
    { name: "guest-web", matches: 3127 },
    { name: "no-servers", matches: 14 },
  ],
  "/status/traffic": [
    { address: "192.168.1.20", name: "laptop", mac: "02:00:00:00:00:20", interface: "eth1", connections: 96, receiveBitsPerSecond: 48.2e6, sendBitsPerSecond: 2.1e6 },
    { address: "192.168.1.31", name: "television", mac: "02:00:00:00:00:31", interface: "eth1", connections: 12, receiveBitsPerSecond: 17.5e6, sendBitsPerSecond: 0.3e6 },
    { address: "192.168.1.10", name: "nas", mac: "02:00:00:00:00:10", interface: "eth1", connections: 24, receiveBitsPerSecond: 0.4e6, sendBitsPerSecond: 6.8e6 },
  ],
  "/status/connections": {
    total: 3,
    connections: [
      { protocol: "tcp", state: "established", source: "192.168.1.20", sourcePort: 50112, destination: "203.0.113.80", destinationPort: 443, translatedSource: "198.51.100.10", sentBytes: 2.1e6, receivedBytes: 734e6, fastPath: true, expiresSeconds: 86300 },
      { protocol: "udp", source: "192.168.1.31", sourcePort: 41822, destination: "203.0.113.17", destinationPort: 443, translatedSource: "198.51.100.10", sentBytes: 1.2e6, receivedBytes: 212e6, fastPath: true, expiresSeconds: 110 },
      { protocol: "tcp", state: "established", source: "192.168.1.10", sourcePort: 38220, destination: "203.0.113.5", destinationPort: 22, translatedSource: "198.51.100.10", sentBytes: 88e6, receivedBytes: 0.9e6, fastPath: false, expiresSeconds: 86000 },
    ],
  },
  "/certificates": () => [
    { name: "home", domains: ["*.home.example.com"], state: "valid", issuer: "Let's Encrypt E7", expires: ago(-81 * day), next: ago(-51 * day) },
    { name: "shop", domains: ["shop.example.com"], state: "valid", issuer: "Let's Encrypt E7", expires: ago(-62 * day), next: ago(-32 * day) },
    { name: "photos", domains: ["photos.example.com"], state: "requesting", selfSigned: true },
  ],
  "/status/leases": () => [
    { address: "192.168.1.120", mac: "02:00:00:00:00:20", hostname: "laptop", expires: ago(-600) },
    { address: "192.168.1.131", mac: "02:00:00:00:00:31", hostname: "television", expires: ago(-420) },
  ],
  "/status/devices": [
    { mac: "02:00:00:00:00:20", addresses: ["192.168.1.120"], interface: "eth1", hostname: "laptop" },
    { mac: "02:00:00:00:00:31", addresses: ["192.168.1.131"], interface: "eth1", hostname: "television" },
  ],
  "/config/history": () => [
    { version: 12, time: ago(2 * day), user: "admin", comment: "Guest network", current: true },
    { version: 11, time: ago(3 * day), user: "admin", comment: "Port forward for the game server", current: false },
    { version: 10, time: ago(9 * day), user: "ann", current: false },
  ],
  "/config/history/11": () => ({
    info: { version: 11, time: ago(3 * day), user: "admin", comment: "Port forward for the game server", current: false },
    changes: [{ kind: "added", path: ["portForwards", "game"] }],
    restore: {
      changes: [
        { kind: "removed", path: ["zones", "guest"] },
        { kind: "removed", path: ["policies", "guest-internet"] },
      ],
      problems: [],
    },
  }),
  "/objects": () => [
    { name: "admins", type: "static", count: 1, entries: ["192.168.1.20"] },
    { name: "servers", type: "static", count: 2, entries: ["192.168.1.10", "192.168.1.20-192.168.1.30"] },
    { name: "updates", type: "dns", count: 2, entries: ["203.0.113.40", "2001:db8:40::1"], updated: ago(3) },
    { name: "quarantine", type: "dynamic", count: 1, entries: ["192.168.1.77"], updated: ago(50) },
    { name: "nas", type: "static", count: 1, entries: ["192.168.1.10"] },
    { name: "core-router", type: "static", count: 1, entries: ["192.168.1.2"] },
  ],
  "/status/updates": () => ({
    supported: true,
    systems: [
      { name: "a", version: "0.1.0", installed: ago(30 * day), state: "running" },
      { name: "b", version: "0.0.9", installed: ago(61 * day), state: "previous" },
    ],
    online: { version: "0.2.0", built: ago(2 * day), size: 912e6, newer: true },
    checked: ago(90),
  }),
  "/status/drives": {
    supported: true, state: "single",
    drives: [
      { name: "sda", size: 256060514304, model: "Example SSD 256GB", serial: "EX256-0001", state: "system" },
      { name: "sdb", size: 256060514304, model: "Example SSD 256GB", serial: "EX256-0002", state: "free" },
    ],
  },
  "/status/alerts": () => [
    { time: ago(35), event: "link", message: "eth2 has no link" },
    { time: ago(2 * day), event: "commit", message: "admin committed version 12" },
  ],
  "/status/vpn": () => [
    {
      interface: "vpn0", type: "wireguard", publicKey: "ExampleKeyOfThisFirewallDoNotUseAAAAAAAAAAA=",
      peers: [],
    },
  ],
  "/status/web-firewall": { running: true, services: [{ name: "shop", mode: "detect", inspected: 18230, suspicious: 6, blocked: 0 }] },
  "/status/sdwan": () => ({
    lines: [
      { name: "fiber", interface: "pppoe0", measure: { state: "up", since: ago(3 * day), latencyMs: 6.2, jitterMs: 0.4, lossPercent: 0 } },
      { name: "lte", interface: "wwan0", measure: { state: "up", since: ago(3 * day), latencyMs: 38.5, jitterMs: 9.1, lossPercent: 0.2 } },
    ],
    tunnels: [],
    choices: [{ policyRoute: "calls", to: "the internet", ways: ["fiber"], goodEnough: true }],
  }),
  "/events": (query) =>
    [
      { id: 7, time: ago(1), kind: "policy", action: "allow", policy: "inside-to-internet", protocol: "tcp", source: "192.168.1.20", sourcePort: 50112, destination: "203.0.113.80", destinationPort: 443, app: "web", serverName: "www.example.com", in: "eth1", out: "eth0" },
      {
        id: 6, time: ago(4), kind: "web", action: "alert", service: "shop", request: "GET /search", source: "203.0.113.66", reference: "k7d2m9xq", signature: "SQL Injection Attack Detected via libinjection", signatureId: "942100", severity: "critical",
        findings: [{ rule: 942100, message: "SQL Injection Attack Detected via libinjection", severity: "critical", place: "parameter", field: "q", category: "SQL injection" }],
      },
      { id: 5, time: ago(6), kind: "policy", action: "reject", policy: "no-servers", protocol: "tcp", source: "192.168.20.14", sourcePort: 40110, destination: "192.168.1.10", destinationPort: 445, in: "eth2", out: "eth1" },
      { id: 4, time: ago(12), kind: "policy", action: "deny", protocol: "tcp", source: "203.0.113.9", sourcePort: 51515, destination: "198.51.100.10", destinationPort: 23, in: "eth0" },
    ]
      .filter((e) => !query.get("kind") || e.kind === query.get("kind"))
      .filter((e) => query.get("search") !== "action:blocked" || ["deny", "reject", "block"].includes(e.action)),
  "/vpn/phones": { address: "home.example.com", ready: false, warnings: [], zone: "inside" },
  "/status/modules": [
    { name: "platform", description: "Runs the modules and your own containers", state: "running", version: "0.1.0" },
    { name: "ips", description: "Looks for attacks in the traffic of policies that ask for it", state: "running", version: "0.1.0" },
    { name: "dns-filter", description: "Blocks unwanted names for the zones with dns access", state: "off", message: "Not used by the configuration" },
  ],
  "/status/telemetry": () => [
    { name: "siem", type: "log-server", state: "working", sent: 48211, lost: 0, lastSent: ago(0) },
    { name: "ntop", type: "flow-collector", state: "working", sent: 90377, lost: 0, lastSent: ago(0) },
  ],
};
