// What the pictures show of a firewall in use, because the service that they are
// taken from has no traffic. The addresses are from networks meant for examples.
const ago = (minutes) => new Date(Date.now() - minutes * 60000).toISOString();
const offloads = (xdp) => [...["rss", "checksum", "tso", "gro", "udp-gro"].map((name) => ({ name, state: "active" })), { name: "xdp", state: xdp }, { name: "ipsec", state: "unavailable" }, { name: "flow-offload", state: "unavailable" }, { name: "sriov", state: "unavailable" }];

/** What services wrote. */
const said = [
  ["dhcp", "info", "dnsmasq-dhcp", "DHCPACK(eth1) 192.168.1.52 02:00:00:00:00:52 tablet"],
  ["dhcp", "info", "dnsmasq-dhcp", "DHCPREQUEST(eth1) 192.168.1.52 02:00:00:00:00:52"],
  ["vpn", "info", "ann-phone", "ann-phone is connected to wg0 from 198.51.100.24:51820"],
  ["wifi", "info", "hostapd", "wlan0: STA 02:00:00:00:00:44 IEEE 802.11: associated"],
  ["internet", "warning", "pppd", "No response to 5 echo-requests"],
  ["internet", "info", "pppd", "local  IP address 198.51.100.10"],
  ["routing", "info", "bgpd", "%ADJCHANGE: neighbor 192.0.2.1(Unknown) in vrf default Up"],
  ["changes", "info", "ann", "Commit the configuration: version 12"],
  ["dynamic-dns", "info", "kvguardd", "dynamic DNS updated name=home.example.com addresses=[198.51.100.10]"],
  ["dns", "error", "unbound", "failed to resolve host dns.example"],
  ["time", "info", "chronyd", "Selected source 192.0.2.123"],
  ["certificates", "info", "kvguardd", "certificate received certificate=shop"],
].map(([part, level, name, text], i) => ({ id: 1000 - i, time: ago(i * 2), kind: "service", part, level, name, text }));

const day = 24 * 60;
const quarantineRules = () => [
  { name: "honeypot", matches: 0, devices: 0, unavailable: [] },
  { name: "critical-attacks", matches: 4, devices: 1, last: ago(12), unavailable: [] },
  { name: "malware", matches: 1, devices: 1, last: ago(31), unavailable: [] },
  { name: "repeated-attacks", matches: 9, devices: 2, last: ago(6), unavailable: [] },
  { name: "threat-feeds", matches: 3, devices: 2, last: ago(2 * day), unavailable: ["threat"] },
  { name: "suspicious-behaviour", matches: 2, devices: 1, last: ago(3 * day), unavailable: ["flood"] },
];

/** A line that looks like traffic, between two values. The same every time. */
const wave = (n, from, to, seed = 1) => Array.from({ length: n }, (_, i) => from + (to - from) * (0.5 + 0.28 * Math.sin(i / 23 + seed) + 0.14 * Math.sin(i / 5 + 2 * seed) + 0.08 * Math.sin(i * 1.7 + seed)));
const used = (names) => names.map(([key, gigabytes, name], i) => ({ key, name, receivedBytes: gigabytes * 0.93e9, sentBytes: gigabytes * (0.07 + i * 0.001) * 1e9 }));

const reported = {
  site: [["youtube.com", 14.1, 402, 0, 4], ["netflix.com", 9.6, 88, 0, 2], ["example.com", 5.2, 1290, 0, 9], ["whatsapp.net", 1.9, 611, 0, 5], ["games.example", 0.8, 214, 131, 1], ["example.org", 0.4, 95, 0, 3], ["ads.example", 0, 340, 340, 7]],
  app: [["youtube", 14.1, 402, 0, 4, "YouTube"], ["netflix", 9.6, 88, 0, 2, "Netflix"], ["web", 6.9, 1604, 471, 9, "Other websites"], ["whatsapp", 1.9, 611, 0, 5, "WhatsApp"], ["dns", 0.1, 5120, 0, 9, "DNS"]],
  device: [["02:00:00:00:00:20", 18.4, 2107, 12, 1, "laptop"], ["02:00:00:00:00:31", 11.2, 640, 2, 1, "television"], ["02:00:00:00:00:52", 2.8, 1377, 131, 1, "tablet"], ["02:00:00:00:00:10", 0.9, 310, 0, 1, "nas"]],
  category: [["video", 23.7, 490, 0, 5, "Video"], ["general", 6.9, 1604, 471, 9, "Websites and large providers"], ["messaging", 1.9, 611, 0, 5, "Messaging"], ["network", 0.1, 5120, 0, 9, "Network services"]],
  country: [["US", 19.7, 3011, 17, 9], ["NL", 7.4, 1820, 0, 8], ["DE", 4.2, 990, 3, 6], ["IE", 1.3, 402, 0, 5]],
  policy: [["inside-to-internet", 31.1, 7320, 0, 9], ["", 0, 340, 340, 7], ["no-games", 0, 131, 131, 1], ["guest-web", 1.4, 312, 0, 2]],
  user: [["ann", 19.6, 2400, 12, 2], ["", 9.1, 3120, 340, 6], ["ben", 2.8, 1377, 131, 1]],
  port: [["tcp 443", 22.4, 2650, 471, 9], ["udp 443", 9.9, 410, 0, 6], ["udp 53", 0.1, 5120, 0, 9], ["tcp 80", 0.1, 88, 0, 5]],
  host: [["rr1.youtube.com", 9.4, 120, 0, 4], ["www.example.com", 3.1, 800, 0, 9]],
};

/** Enough of the search for the examples: words of field:value with commas and a minus, and or between groups. */
const fits = (search, of) =>
  !search || search.split(" or ").some((g) => g.split(" ").every((w) => {
    const [, not, field, text] = /^(-?)([a-z]+):(.*)$/.exec(w) ?? [];
    return !field || text.split(",").some((v) => of(field).includes(v)) === !not;
  }));
const blocked = ["deny", "reject", "block"];

const talk = { id: "example", title: "Why does the guest network have no websites?", user: "admin", started: ago(4), busy: false, problems: 0, proposals: 1 };

/** The load balancer at work. One of its servers is down and one drains. */
function balancers() {
  const server = (name, address, state, total, more = {}) => ({
    name, entry: name, address, state, connections: 0, queued: 0, perSecond: 0, weight: state === "draining" ? 0 : 1, totalConnections: total, bytesIn: total * 2200, bytesOut: total * 142e3, errors: 0,
    answers: { ok: Math.round(total * 0.95), redirect: Math.round(total * 0.03), clientError: Math.round(total * 0.02), serverError: 0 }, times: { queue: 0, connect: 1, response: 24, total: 61 }, failures: 0, changedSeconds: 3 * 86400, downSeconds: 0, checkMilliseconds: 4, ...more,
  });
  const servers = [
    server("web1", "192.168.1.10:8080", "up", 10412, { connections: 14, perSecond: 41, maxConnections: 200 }),
    server("web2", "192.168.1.11:8080", "up", 7818, { connections: 11, perSecond: 32, maxConnections: 200, times: { queue: 0, connect: 1, response: 31, total: 77 } }),
    server("web3", "192.168.1.12:8080", "down", 2204, { failures: 2, errors: 9, changedSeconds: 1100, check: "Layer4 connection problem: Connection refused" }),
    server("old", "192.168.1.9:8080", "draining", 1730, { connections: 2, changedSeconds: 5400 }),
  ];
  const mail = ["mx1", "mx2"].map((n, i) => ({ ...server(n, `192.168.1.${30 + i}:25`, "up", 420 - i * 9, { connections: 1, perSecond: 1 }), answers: undefined }));
  const sum = (l, k) => l.reduce((a, x) => a + (x[k] ?? 0), 0);
  const backend = (name, mode, of, more) => ({ name, pool: name, mode, up: true, servers: of, retries: 0, queued: 0, ...Object.fromEntries(["connections", "perSecond", "totalConnections", "bytesIn", "bytesOut", "errors"].map((k) => [k, sum(of, k)])), changedSeconds: 3 * 86400, downSeconds: 0, ...more });
  const front = (zone, port, mode, service, more) => ({ zone, port, mode, services: [service], up: true, mostConnections: 96, maxConnections: 20000, bytesIn: 0, bytesOut: 0, denied: 0, errors: 0, ...more });
  return {
    running: true, uptimeSeconds: 3 * 86400, connections: 58, maxConnections: 20000,
    frontends: [
      front("outside", 443, "https", "shop", { connections: 27, perSecond: 9, requestsPerSecond: 73, totalConnections: 4120, totalRequests: 22164, bytesIn: 49e6, bytesOut: 3.1e9, denied: 12, errors: 3, answers: { ok: 21055, redirect: 665, clientError: 443, serverError: 1 } }),
      front("outside", 25, "tcp", "mail", { connections: 2, perSecond: 2, totalConnections: 831, bytesIn: 1.8e6, bytesOut: 118e6, mostConnections: 8 }),
    ],
    backends: [backend("shop", "https", servers, { retries: 4, answers: { ok: 21055, redirect: 665, clientError: 443, serverError: 1 }, times: { queue: 0, connect: 1, response: 27, total: 68 } }), backend("mail", "tcp", mail, { times: { queue: 0, connect: 2, response: 0, total: 900 } })],
  };
}

export const status = {
  "/assistant": { enabled: true, model: "example-model", withoutLogs: false, tokensToday: 18400, dailyTokens: 1000000, conversations: [talk] },
  "/assistant/conversations/example": {
    info: talk,
    entries: [
      { kind: "question", time: ago(4), text: talk.title, screen: "Policies" },
      { kind: "step", time: ago(4), text: "Read the configuration of policy" },
      { kind: "step", time: ago(4), text: 'Read 40 lines of the traffic log with "guest"' },
      {
        kind: "proposal", time: ago(3), text: "Allow websites for guests",
        proposal: {
          number: 1, reason: "Guests can only ask for names now. This lets them open websites, and nothing else.", commands: [], warnings: [],
          changes: [
            { kind: "added", path: ["policies", "guest-web"] },
            { kind: "added", path: ["policies", "guest-web", "from"], after: "guest" },
            { kind: "added", path: ["policies", "guest-web", "to"], after: "outside" },
            { kind: "added", path: ["policies", "guest-web", "services"], after: "http, https" },
            { kind: "added", path: ["policies", "guest-web", "action"], after: "allow" },
          ],
        },
      },
      { kind: "answer", time: ago(3), text: "No policy on this page lets the zone guest reach the internet, so the block at the end stops it. The log shows the same. Apply the fix if guests may open websites." },
    ],
  },
  "/reports/traffic": (query) => {
    const row = ([key, gigabytes, count, blocked, devices, label], i) => ({ key, label, count, blocked, devices, receivedBytes: Math.round(gigabytes * 0.93e9), sentBytes: Math.round(gigabytes * 0.07e9), first: ago(day - 17 * i), last: ago(3 + 11 * i) });
    const n = 144;
    const bars = Array.from({ length: n }, (_, i) => ({ count: Math.round(wave(n, 12, 90, 2)[i]), blocked: Math.round(wave(n, 0, 9, 7)[i]), receivedBytes: wave(n, 2e7, 4.4e8, 2)[i], sentBytes: wave(n, 2e6, 3e7, 5)[i] }));
    return {
      enabled: true, since: ago(40 * day), from: ago(day), until: ago(0), stepSeconds: 600, bars,
      total: { count: 8103, blocked: 471, receivedBytes: 30.2e9, sentBytes: 2.3e9 },
      lists: query.getAll("by").map((by) => ({ by, total: reported[by]?.length ?? 0, rows: (reported[by] ?? []).map(row) })),
    };
  },
  "/reports/advice": [
    { kind: "risky-app", importance: "high", title: "BitTorrent is used", text: "1 device in inside share files with strangers. Block it unless you know about it.", search: "app:bittorrent", rule: { action: "block", from: "inside", to: "outside", app: "bittorrent" } },
    { kind: "wide-policy", importance: "medium", title: "Policy guest-web allows more than is used", text: "It allows every service, but only tcp 443, tcp 80 was used. Name these services in the policy, so nothing else gets through.", policy: "guest-web", search: "policy:guest-web" },
    { kind: "no-policy", importance: "medium", title: "tcp 8883 from inside to outside is refused again and again", text: "214 connections from 1 device found no policy that allows it. If something does not work there, allow it. Otherwise find out what tries.", search: "port:\"tcp 8883\"", rule: { action: "allow", from: "inside", to: "outside", port: "tcp 8883" } },
    { kind: "unused-policy", importance: "low", title: "Policy old-server is not used", text: "Nothing matched it in this time. If it is not for something rare, turn it off and delete it later.", policy: "old-server" },
  ],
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
      published: [
        { name: "shop", requests: wave(n, 24, 96, 2), errors: wave(n, 0, 0.6, 9), response: wave(n, 18, 42, 4), up: Array(n).fill(100).fill(66.7, 250) },
        { name: "mail", requests: wave(n, 2, 11, 5), errors: wave(n, 0, 0.1, 3), response: wave(n, 1, 4, 6), up: Array(n).fill(100) },
      ],
    };
  },
  "/status/controllers": () => {
    const port = (id, up, vlan, uplink) => ({ id: String(id), up, vlan, uplink });
    const networks = [{ name: "Default", vlan: 0 }, { name: "things", vlan: 20 }, { name: "cameras", vlan: 30 }];
    // What can be turned on and off follows from the ports and Wi-Fi networks.
    const whole = (s) => ({
      readOnly: false, ...s,
      equipment: s.equipment.map((e) => ({ canReboot: true, ...e })),
      interfaces: [
        ...(s.interfaces ?? []),
        ...s.equipment.flatMap((e) => e.ports.map((p) => ({ id: `${e.mac}/${p.id}`, name: /^\d+$/.test(p.id) ? `Port ${p.id}` : p.id, kind: "port", equipment: e.mac, port: p.id, enabled: p.id !== "7", up: p.up, locked: p.uplink ? "It leads to this firewall or to other equipment, so turning it off could cut off a part of the network" : undefined }))),
        ...s.wifi.map((w) => ({ id: `wifi/${w.id}`, name: w.name, kind: "wifi", wifi: w.id, enabled: w.enabled })),
      ],
    });
    const router = "02:00:00:00:01:04";
    return [
      { name: "mobile", type: "openwrt", state: "connected", product: "OpenWrt", version: "24.10.4", seen: ago(0), devices: 1, networks: [networks[0]], wifi: [],
        equipment: [{ mac: router, name: "5g-router", model: "Example 5G CPE", kind: "switch", version: "24.10.4", up: true, ports: [port("lan1", true, 0, true), port("lan2", false, 0)] }],
        interfaces: [
          { id: "lan", name: "lan", kind: "network", equipment: router, enabled: true, up: true, locked: "This firewall reaches the device there, and could not turn it on again" },
          { id: "wwan", name: "wwan", kind: "mobile", equipment: router, enabled: false, up: false, switchedBy: "watchdog main-line" },
        ] },
      { name: "home", type: "unifi", state: "connected", product: "UniFi Network", version: "10.6.111", seen: ago(0), devices: 14, networks,
        equipment: [
          { mac: "02:00:00:00:01:01", name: "Cupboard", model: "USW-24-PoE", kind: "switch", address: "192.168.1.2", version: "7.2.123", up: true, ports: [port(1, true, 0, true), port(2, true, 0, true), port(3, true, 0), port(4, true, 30), port(5, false, 0), port(6, true, 20), port(7, false, 0), port(8, false, 0)] },
          { mac: "02:00:00:00:01:02", name: "Living room", model: "U7-Pro", kind: "access-point", address: "192.168.1.3", version: "8.0.49", up: true, above: "02:00:00:00:01:01", abovePort: "2", ports: [] },
        ],
        wifi: [{ id: "a", name: "Home", vlan: 0, enabled: true }, { id: "b", name: "Things", vlan: 20, enabled: true }] },
      { name: "garage", type: "mikrotik", state: "connected", product: "RouterOS", version: "7.22", seen: ago(0), devices: 3, networks, wifi: [],
        equipment: [{ mac: "02:00:00:00:01:03", name: "garage", model: "CRS310-8G+2S+", kind: "switch", version: "7.22", up: true, ports: [port("ether1", true, 0, true), port("ether2", true, 0)] }] },
    ].map(whole);
  },
  "/status/virtual-machines": () => [
    { name: "debian", address: "192.168.60.2", hardwareAddress: "52:54:0a:31:7c:02", state: "running", screen: true, memoryBytes: 2.2e9, cpuPercent: 3.4, diskBytes: 1.9e9 },
    { name: "desk", address: "192.168.60.3", hardwareAddress: "52:54:0a:31:7c:03", state: "starting", message: "Fetching the installer: 41 %", screen: false },
  ],
  "/status/storage": () => [
    {
      name: "nas", type: "nfs", state: "running", sizeBytes: 15.9e12, freeBytes: 9.2e12, disks: [
        { id: "a1", workload: "gonzo", path: "/downloads", place: "kuvryn-guard/gonzo/downloads", machine: false, inUse: true, ready: true },
        { id: "a2", workload: "debian", path: "data", place: "kuvryn-guard/debian/data", machine: true, inUse: true, ready: true },
        { id: "a3", workload: "films", path: "/media", place: "kuvryn-guard/films/media", machine: false, inUse: false, ready: false },
      ],
    },
    { name: "san", type: "iscsi", state: "fault", message: "192.168.1.20 does not answer", initiator: "iqn.2026-12.io.github.azrtydxb:kvguard-0242ac120002", disks: [] },
  ],
  "/status/host-devices": () => {
    const all = { connected: true, shared: false, forContainers: true, forVirtualMachines: true, usedBy: [], files: [] };
    return [
      { ...all, name: "zigbee", device: "usb:10c4:ea60:0001", title: "Silicon Labs CP2102N USB to UART Bridge", kind: "serial", serial: "0001", port: "1-2", usedBy: ["home"], files: ["/dev/bus/usb/001/003", "/dev/ttyUSB0"] },
      { ...all, device: "bluetooth:0a12:0001", title: "Cambridge Silicon Radio Bluetooth Dongle", kind: "bluetooth", port: "1-3", shared: true },
      { ...all, device: "gpu:1002:13c0", title: "AMD Raphael", kind: "gpu", port: "0000:0a:00.0", shared: true, forVirtualMachines: false, message: "Its driver starts when a container uses it" },
      { ...all, device: "usb:18d1:9302", title: "Google Coral USB Accelerator", kind: "accelerator", port: "2-1" },
      { ...all, device: "usb:051d:0002:AS2043", title: "American Power Conversion Back-UPS", kind: "input", port: "1-4", forContainers: false, forVirtualMachines: false, message: "It is the UPS of the firewall" },
    ];
  },
  "/status/workload-backups": () => {
    const all = [
      { name: "debian", type: "virtual-machine", stored: true, exists: true, bytes: 21.5e9 },
      { name: "wiki", type: "container", stored: true, exists: true, bytes: 312e6 },
    ];
    const night = (n) => ({ id: `b-${n}`, schedule: "nightly", destination: "nas", firewall: "kvguard", started: ago(7 * 60 + n * day), finished: ago(7 * 60 - 4 + n * day), state: "complete", workloads: all });
    return {
      destinations: [{ name: "nas", state: "available", checked: ago(1) }],
      schedules: [{ name: "nightly", last: ago(7 * 60), next: ago(7 * 60 - day) }],
      backups: [night(0), night(1), { ...night(2), state: "partial", workloads: [all[0], { ...all[1], stored: false, message: "Its files could not be read" }] }],
    };
  },
  "/status/capabilities": () => ({
    missing: [],
    capabilities: [
      ["mobile", "Internet over 4G or 5G", ["wwan0"]], ["ups", "UPS (battery backup) on a USB cable", ["Example UPS 750"]], ["gps", "Time from a GPS receiver", ["/dev/ttyACM0"]],
      ["pulse", "Time from a pulse each second (PPS)", [], "No device with a pulse was found"], ["clock", "Time from a hardware clock (PTP)", ["/dev/ptp0"]], ["ptp-hardware", "Time stamps in the network card, for PTP", ["eth0", "eth1", "eth2", "eth3"]],
      ["mirror", "Everything on two drives", ["nvme0n1", "sda"]], ["early-drop", "Network cards that drop blocked senders themselves", ["eth0", "eth1"]], ["modules", "Modules and containers", []], ["virtual-machines", "Virtual machines", []], ["wifi", "Wi-Fi", ["wlan0"]],
    ].map(([name, title, found, reason]) => ({ name, title, found, available: !reason, reason })),
  }),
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
    sensorChips: ["coretemp", "nct6798", "nvme"], sensorDrivers: [{ name: "nct6775", loaded: true }],
    readings: [{ name: "Processor", unit: "watt", value: 9.4 }],
    fileSystems: [
      { path: "/", device: "nvme0n1p2", type: "ext4", size: 6.1e9, used: 2.4e9 },
      { path: "/var/lib/kvguard", device: "nvme0n1p4", type: "ext4", size: 1e9, used: 0.05e9 },
      { path: "/var/log", device: "nvme0n1p5", type: "btrfs", size: 238e9, used: 21e9 },
    ],
    drives: [{ name: "nvme0n1", kind: "nvme", model: "Example SSD 256GB", serial: "EX256-0001", firmware: "2B1Q", size: 256060514304, readBytesPerSecond: 0, writeBytesPerSecond: 81920, busyPercent: 0.4, health: "good", reasons: [], celsius: 43.9, wearPercent: 3, sparePercent: 100, hours: 4210, starts: 18, writtenBytes: 6.4e12, errors: 0, checked: ago(12) }],
    ports: [
      { name: "eth0", mac: "02:00:00:00:00:01", up: true, kind: "copper", card: "Intel I226-V", megabits: 1000, halfDuplex: false, vendor: "Intel", model: "Ethernet Controller I226-V", driver: "igc", firmware: "2017:888d", slot: "5.0 GT/s x1", slotMax: "5.0 GT/s x1", queues: 4, mtu: 1500, mtuMax: 9216, flowControl: "off", offloads: offloads("available"), receiveBitsPerSecond: 186e6, sendBitsPerSecond: 14e6, receivePacketsPerSecond: 16900, sendPacketsPerSecond: 8200, received: 612e6, sent: 301e6, damaged: 0, missed: 0, dropped: 214, linkLosses: 1 },
      { name: "eth1", mac: "02:00:00:00:00:02", up: true, kind: "copper", card: "Intel I226-V", megabits: 1000, halfDuplex: false, vendor: "Intel", model: "Ethernet Controller I226-V", driver: "igc", firmware: "2017:888d", slot: "5.0 GT/s x1", slotMax: "5.0 GT/s x1", queues: 4, mtu: 1500, mtuMax: 9216, flowControl: "off", offloads: offloads("available"), receiveBitsPerSecond: 14e6, sendBitsPerSecond: 186e6, receivePacketsPerSecond: 8300, sendPacketsPerSecond: 17000, received: 309e6, sent: 618e6, damaged: 3, missed: 0, dropped: 1822, linkLosses: 2 },
      { name: "eth2", mac: "02:00:00:00:00:03", up: false, kind: "copper", card: "Realtek RTL8125 2.5GbE", vendor: "Realtek", model: "RTL8125 2.5GbE Controller", driver: "r8169", firmware: "rtl8125b-2_0.0.2", slot: "5.0 GT/s x1", slotMax: "5.0 GT/s x1", queues: 4, mtu: 1500, mtuMax: 9194, flowControl: "off", offloads: offloads("unavailable"), receiveBitsPerSecond: 0, sendBitsPerSecond: 0, receivePacketsPerSecond: 0, sendPacketsPerSecond: 0, received: 0, sent: 0, damaged: 0, missed: 0, dropped: 0, linkLosses: 0 },
      { name: "eth3", mac: "02:00:00:00:00:04", up: true, kind: "sfp", card: "Intel X710 10GbE SFP+", megabits: 10000, halfDuplex: false, vendor: "Intel", model: "Ethernet Controller X710 for 10GbE SFP+", driver: "i40e", firmware: "9.20", slot: "8.0 GT/s x4", slotMax: "8.0 GT/s x8", queues: 4, mtu: 1500, mtuMax: 9702, flowControl: "off", offloads: offloads("available").map((o) => (o.name === "sriov" ? { ...o, state: "active" } : o)), virtualFunctionsMax: 64, receiveBitsPerSecond: 2.1e6, sendBitsPerSecond: 1.4e6, receivePacketsPerSecond: 410, sendPacketsPerSecond: 380, received: 18e6, sent: 17e6, damaged: 0, missed: 0, dropped: 12, linkLosses: 0, module: { vendor: "Example Optics", part: "SFP-10G-SR", serial: "EO7731", celsius: 46.2, volts: 3.29, receiveDbm: -2.8, sendDbm: -2.3, receiveLowDbm: -13.9 } },
      { name: "wlan0", mac: "02:00:00:00:00:05", up: true, kind: "wifi", card: "MediaTek MT7922 802.11ax", vendor: "MediaTek", model: "MT7922 802.11ax PCI Express Wireless Network Adapter", driver: "mt7921e", slot: "5.0 GT/s x1", slotMax: "5.0 GT/s x1", queues: 1, receiveBitsPerSecond: 3.2e6, sendBitsPerSecond: 9.8e6, receivePacketsPerSecond: 620, sendPacketsPerSecond: 1100, received: 8e6, sent: 14e6, damaged: 0, missed: 0, dropped: 31, linkLosses: 1 },
    ],
    processes: [
      { name: "kvguardd", count: 1, percent: 2.1, memory: 188e6 },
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
      { field: "device", values: [{ value: "laptop", count: 604 }, { value: "television", count: 377 }, { value: "tablet", count: 131 }, { value: "none", count: 91 }] },
      { field: "user", values: [{ value: "ann", count: 604 }, { value: "none", count: 549 }, { value: "ben", count: 131 }] },
      { field: "action", values: [{ value: "allow", count: 1012 }, { value: "deny", count: 241 }, { value: "block", count: 24 }, { value: "alert", count: 7 }] },
      { field: "source", values: [{ value: "192.168.1.20", count: 604 }, { value: "192.168.1.31", count: 377 }, { value: "203.0.113.66", count: 91 }] },
      { field: "destination", values: [{ value: "203.0.113.80", count: 512 }, { value: "203.0.113.17", count: 311 }, { value: "198.51.100.10", count: 241 }] },
      { field: "port", values: [{ value: "443", count: 899 }, { value: "53", count: 110 }, { value: "22", count: 64 }] },
      { field: "app", values: [{ value: "youtube", count: 402 }, { value: "web", count: 298 }] },
      { field: "part", values: [["dhcp", 1840], ["vpn", 212], ["dns", 96], ["reverse-proxy", 2214], ["routing", 41], ["wifi", 388], ["time", 27], ["changes", 64], ["configuration", 12], ["internet", 19], ["certificates", 4], ["dynamic-dns", 6], ["quarantine", 3]].map(([value, count]) => ({ value, count })) },
      { field: "level", values: [{ value: "info", count: 4790 }, { value: "warning", count: 41 }, { value: "error", count: 3 }] },
      { field: "policy", values: [{ value: "inside-to-internet", count: 921 }, { value: "none", count: 241 }, { value: "guest-web", count: 91 }] },
    ],
  }),
  "/status": () => ({
    hostname: "kvguard", softwareVersion: "0.1.0", architecture: "amd64", uptimeSeconds: 1036800, cpuCount: 4, load: 0.32, memoryTotal: 8.2e9, memoryUsed: 1.9e9, connections: 412, connectionsMax: 262144,
    version: { version: 12, time: ago(2 * day), user: "admin", comment: "Guest network", current: true },
  }),
  "/status/interfaces": [
    { name: "eth0", mac: "02:00:00:00:00:01", up: true, kind: "copper", card: "Intel I226-V", speedMbps: 1000, addresses: ["198.51.100.10/24"], rxBytes: 842e9, txBytes: 96e9 },
    { name: "eth1", mac: "02:00:00:00:00:02", up: true, kind: "copper", card: "Intel I226-V", speedMbps: 1000, addresses: ["192.168.1.1/24", "2001:db8:10::1/64"], rxBytes: 98e9, txBytes: 851e9 },
    { name: "eth2", mac: "02:00:00:00:00:03", up: false, kind: "copper", card: "Realtek RTL8125 2.5GbE", addresses: [], rxBytes: 0, txBytes: 0 },
    { name: "eth3", mac: "02:00:00:00:00:04", up: true, kind: "sfp", card: "Intel X710 10GbE SFP+", speedMbps: 10000, addresses: [], rxBytes: 21e9, txBytes: 19e9 },
    { name: "wlan0", mac: "02:00:00:00:00:05", up: true, kind: "wifi", card: "MediaTek MT7922 802.11ax", addresses: [], rxBytes: 9e9, txBytes: 17e9 },
  ],
  "/status/spanning-tree": () => [
    {
      bridge: "lab", protocol: "rstp", bridgeId: "61440/02:00:00:00:00:e2", rootId: "32768/02:00:00:00:10:01", root: false, rootPort: "eth2", rootCost: 20000, topologyChanges: 3, lastChange: ago(95), lastChangePort: "eth2",
      ports: [
        { name: "eth2", role: "root", state: "forwarding", edge: false, cost: 20000, neighbor: "rstp", designatedBridge: "32768/02:00:00:00:10:01", bpdusReceived: 2868, bpdusSent: 5 },
        { name: "eth3", role: "designated", state: "forwarding", edge: true, cost: 20000, designatedBridge: "61440/02:00:00:00:00:e2", bpdusReceived: 0, bpdusSent: 2871 },
      ],
    },
  ],
  "/status/wifi": [
    {
      name: "wlan0", driver: "mt7921e", device: "14c3:0616", active: true, state: "sending", country: "BE", roles: ["client", "access-point"], maxNetworks: 1, together: "any-channel", fourAddress: false, band: "5", channel: 36, width: 80,
      bands: [
        { band: "2.4", width: 40, accessPoint: true, channels: Array.from({ length: 13 }, (_, i) => ({ number: i + 1, accessPoint: true })) },
        { band: "5", width: 160, accessPoint: true, channels: [36, 40, 44, 48, 52, 56, 60, 64].map((n) => ({ number: n, accessPoint: n < 50, radar: n > 50 })) },
        { band: "6", width: 160, accessPoint: false, channels: [1, 5, 9, 13].map((n) => ({ number: n, accessPoint: false })) },
      ],
      networks: [{ interface: "wlan0", ssid: "Home", devices: [{ mac: "02:00:00:00:00:44", signalDbm: -52, receiveMbps: 961, sendMbps: 1081, connectedSeconds: 8100 }] }],
    },
  ],
  "/status/policies": () => [
    { name: "inside-to-internet", matches: 48210, total: 2914873, last: ago(0), since: ago(40 * day) },
    { name: "guest-web", matches: 3127, total: 88412, last: ago(3), since: ago(40 * day) },
    { name: "no-servers", matches: 14, total: 96, last: ago(5 * day), since: ago(40 * day) },
    { name: "camera", matches: 0, total: 0, since: ago(40 * day) },
    { name: "everything", matches: 212, total: 9120, last: ago(1), since: ago(40 * day) },
  ],
  "/status/traffic": [
    { address: "192.168.1.20", name: "laptop", mac: "02:00:00:00:00:20", interface: "eth1", connections: 96, receiveBitsPerSecond: 48.2e6, sendBitsPerSecond: 2.1e6 },
    { address: "192.168.1.31", name: "television", mac: "02:00:00:00:00:31", interface: "eth1", connections: 12, receiveBitsPerSecond: 17.5e6, sendBitsPerSecond: 0.3e6 },
    { address: "192.168.1.10", name: "nas", mac: "02:00:00:00:00:10", interface: "eth1", connections: 24, receiveBitsPerSecond: 0.4e6, sendBitsPerSecond: 6.8e6 },
    { address: "192.168.1.44", name: "Ann's phone", mac: "02:00:00:00:00:44", interface: "eth1", connections: 9, receiveBitsPerSecond: 0.7e6, sendBitsPerSecond: 0.1e6 },
    { address: "192.168.20.14", name: "Kitchen speaker", mac: "02:00:00:00:00:52", interface: "eth2", connections: 3, receiveBitsPerSecond: 0.3e6, sendBitsPerSecond: 0.02e6 },
  ],
  "/status/flows": (query) => {
    const f = (device, deviceName, app, port, host, peer, country, receive, send, more = {}) => ({
      device, deviceName, direction: "out", app, protocol: "tcp", port, peer, host, country, policy: "inside-to-internet", from: "inside", to: "internet", connections: 2,
      receiveBitsPerSecond: receive * 1e6, sendBitsPerSecond: send * 1e6, receivedBytes: receive * 9e6, sentBytes: send * 9e6, ...more,
    });
    const all = [
      f("192.168.1.20", "laptop", "steam", 443, "cdn.steam.example.com", "203.0.113.80", "NL", 31.4, 0.4),
      f("192.168.1.31", "television", "netflix", 443, "video.example.net", "203.0.113.17", "NL", 17.3, 0.2),
      f("192.168.1.20", "laptop", "microsoft-365", 443, "mail.example.com", "203.0.113.31", "IE", 9.8, 1.2),
      f("192.168.1.10", "nas", undefined, 22, "backup.example.org", "203.0.113.5", "DE", 0.3, 6.8),
      f("192.168.1.20", "laptop", undefined, 445, "nas", "192.168.1.10", undefined, 5.9, 0.4, { direction: "between", to: "servers", policy: "no-servers" }),
      f("192.168.1.44", "Ann's phone", "whatsapp", 443, "chat.example.com", "203.0.113.44", "US", 0.7, 0.1),
      f("192.168.20.14", "Kitchen speaker", "spotify", 443, "audio.example.net", "203.0.113.52", "SE", 0.32, 0.02, { from: "things", policy: "everything" }),
      f("192.168.20.15", "Front door", undefined, 443, undefined, "203.0.113.77", "DE", 0.01, 0.2, { from: "things", policy: "camera" }),
    ];
    const of = (c, k) => String({ device: c.deviceName, app: c.app ?? `${c.protocol} ${c.port}`, destination: c.host ?? c.peer }[k] ?? c[k] ?? "none");
    const flows = all.filter((c) => fits(query.get("search"), (k) => (k === "address" ? [c.device, c.peer] : [of(c, k)])));
    const top = ["device", "user", "app", "destination", "country", "port", "protocol", "policy", "from", "to"].map((field) => ({ field, values: [...new Set(flows.map((c) => of(c, field)))].map((value) => ({ value, count: flows.filter((c) => of(c, field) === value).length })) }));
    return { total: flows.length, devices: 6, connections: 144, receiveBitsPerSecond: 59.8e6, sendBitsPerSecond: 8.9e6, flows, ...(query.get("values") && { top }) };
  },
  "/status/connections": (query) => {
    const all = [
      { protocol: "tcp", state: "ESTABLISHED", source: "192.168.1.20", deviceName: "laptop", sourcePort: 50112, destination: "203.0.113.80", destinationPort: 443, translatedSource: "198.51.100.10", sentBytes: 2.1e6, receivedBytes: 734e6, fastPath: true, expiresSeconds: 86300 },
      { protocol: "udp", source: "192.168.1.31", deviceName: "television", sourcePort: 41822, destination: "203.0.113.17", destinationPort: 443, translatedSource: "198.51.100.10", sentBytes: 1.2e6, receivedBytes: 212e6, fastPath: true, expiresSeconds: 110 },
      { protocol: "tcp", state: "ESTABLISHED", source: "192.168.1.10", deviceName: "nas", sourcePort: 38220, destination: "203.0.113.5", destinationPort: 22, translatedSource: "198.51.100.10", sentBytes: 88e6, receivedBytes: 0.9e6, fastPath: false, expiresSeconds: 86000 },
    ];
    const of = (c, f) => String({ port: c.destinationPort, device: c.deviceName }[f] ?? c[f] ?? "none");
    const found = all.filter((c) => fits(query.get("search"), (f) => (f === "address" ? [c.source, c.destination] : [of(c, f)])));
    const top = ["device", "source", "destination", "port", "protocol", "state", "tag", "bandwidth"].map((field) => ({ field, values: [...new Set(found.map((c) => of(c, field)))].map((value) => ({ value, count: found.filter((c) => of(c, field) === value).length })) }));
    return { total: found.length, own: 41, connections: found, ...(query.get("values") && { top }) };
  },
  "/status/bandwidths": [{ name: "downloads", downloadBytes: 38.2e9, uploadBytes: 1.1e9, droppedPackets: 48210 }],
  "/certificates": () => [
    { name: "home", domains: ["*.home.example.com"], state: "valid", issuer: "Let's Encrypt E7", expires: ago(-81 * day), next: ago(-51 * day) },
    { name: "shop", domains: ["shop.example.com"], state: "valid", issuer: "Let's Encrypt E7", expires: ago(-62 * day), next: ago(-32 * day) },
    { name: "photos", domains: ["photos.example.com"], state: "requesting", selfSigned: true },
    { name: "firewall", domains: ["fw.home.arpa", "192.168.1.1"], state: "valid", issuer: "Kuvryn Guard inside 4f09a2", expires: ago(-390 * day), next: ago(-258 * day) },
    { name: "wifi", domains: ["wifi.home.arpa"], state: "valid", issuer: "Kuvryn Guard inside 4f09a2", expires: ago(-390 * day), next: ago(-258 * day) },
  ],
  "/certificates/made": () => [
    { use: "vpn-authority", name: "Kuvryn Guard VPN", expires: ago(-3600 * day) },
    { use: "vpn", name: "vpn.example.com", expires: ago(-365 * day) },
  ],
  "/status/leases": () => [
    { address: "192.168.1.120", mac: "02:00:00:00:00:20", hostname: "laptop", expires: ago(-600) },
    { address: "192.168.1.131", mac: "02:00:00:00:00:31", hostname: "television", expires: ago(-420) },
  ],
  "/status/quarantine": () => ({
    enabled: true, monitor: false, starter: [],
    devices: [
      { id: "02:00:00:00:00:31", mac: "02:00:00:00:00:31", addresses: ["192.168.1.31"], interface: "eth1", hostname: "television", rule: "critical-attacks", action: "isolate", earlier: 1, reason: "attack", text: "Attack on 203.0.113.17: ET MALWARE Mirai variant. It was stopped", since: ago(12), until: ago(-108) },
      { id: "02:00:00:00:00:20", mac: "02:00:00:00:00:20", addresses: ["192.168.1.20", "2001:db8:10::20"], interface: "eth1", hostname: "laptop", rule: "malware", action: "restrict", reason: "malware", text: "Transferred a file with Win.Trojan.Agent from files.example.net. It was stopped", since: ago(31), until: ago(-29) },
    ],
    waiting: [{ id: "02:00:00:00:00:44", mac: "02:00:00:00:00:44", addresses: ["192.168.1.44"], interface: "eth1", hostname: "Ann's phone", rule: "repeated-attacks", action: "isolate", reason: "attack", text: "Attack on 198.51.100.7: ET EXPLOIT Suspicious HTTP request. It was stopped", since: ago(6), until: ago(6 - day) }],
    rules: quarantineRules(),
    protected: [
      { name: "home", address: "192.168.1.2", role: "Network controller" },
      { name: "Switch living room", address: "02:00:00:00:00:a1", role: "Switch or access point" },
    ],
  }),
  "/status/quarantine-preview": () => ({
    since: ago(7 * day), detections: 19, rules: quarantineRules(),
    devices: [
      { device: "02:00:00:00:00:31", hostname: "television", address: "192.168.1.31", rule: "critical-attacks", action: "isolate", approval: false, reason: "attack", text: "Attack on 203.0.113.17: ET MALWARE Mirai variant. It was stopped", times: 2, first: ago(4 * day) },
      { device: "02:00:00:00:00:44", hostname: "Ann's phone", address: "192.168.1.44", rule: "repeated-attacks", action: "isolate", approval: true, reason: "attack", text: "Attack on 198.51.100.7: ET EXPLOIT Suspicious HTTP request. It was stopped", times: 1, first: ago(20) },
      { device: "02:00:00:00:00:20", hostname: "laptop", address: "192.168.1.20", rule: "malware", action: "restrict", approval: false, reason: "malware", text: "Transferred a file with Win.Trojan.Agent from files.example.net. It was stopped", times: 1, first: ago(31) },
      { device: "02:00:00:00:00:02", hostname: "home", address: "192.168.1.2", rule: "suspicious-behaviour", action: "alert", approval: false, limitedBy: "Network controller", reason: "scan", text: "Contacted 212 devices in 10 minutes", times: 1, first: ago(3 * day) },
    ],
  }),
  "/status/quarantine-history": () => [
    { device: "02:00:00:00:00:31", hostname: "television", addresses: ["192.168.1.31"], rule: "critical-attacks", action: "isolate", outcome: "active", reason: "attack", text: "Attack on 203.0.113.17: ET MALWARE Mirai variant. It was stopped", since: ago(12), until: ago(-108) },
    { device: "02:00:00:00:00:31", hostname: "television", addresses: ["192.168.1.31"], rule: "critical-attacks", action: "isolate", outcome: "expired", reason: "attack", text: "Attack on 203.0.113.40: ET MALWARE Mirai variant. It was stopped", since: ago(4 * day), until: ago(4 * day - 60) },
    { device: "02:00:00:00:00:61", hostname: "Door camera", addresses: ["192.168.20.61"], rule: "repeated-attacks", action: "isolate", outcome: "declined", endedBy: "admin", reason: "attack", text: "Attack on 192.168.1.10: ET SCAN Suspicious inbound. It was stopped", since: ago(9 * day), until: ago(9 * day - 14) },
    { device: "02:00:00:00:00:20", hostname: "laptop", addresses: ["192.168.1.20"], action: "restrict", outcome: "released", by: "admin", endedBy: "ann", reason: "manual", text: "Opened a strange mail", since: ago(16 * day), until: ago(16 * day - 95) },
  ],
  "/status/honeypot": () => ({
    enabled: true, answers: true,
    senders: [
      { address: "192.168.1.31", mac: "02:00:00:00:00:31", name: "television", interface: "eth1", zone: "inside", quarantined: true, first: ago(26), last: ago(12), count: 47,
        hits: [
          { address: "192.168.1.31", decoy: "192.168.1.250", port: 23, service: "Telnet", first: ago(26), last: ago(12), count: 38, tried: ["User root", "User admin", "User support", "User guest"] },
          { address: "192.168.1.31", decoy: "192.168.1.250", port: 22, service: "SSH", first: ago(24), last: ago(13), count: 9, tried: ["User root, password", "Client SSH-2.0-Go"] },
        ] },
      { address: "192.168.1.44", mac: "02:00:00:00:00:44", name: "Ann's phone", interface: "eth1", zone: "inside", quarantined: false, first: ago(5 * day), last: ago(190), count: 3,
        hits: [{ address: "192.168.1.44", decoy: "192.168.1.250", port: 80, service: "HTTP", first: ago(5 * day), last: ago(190), count: 3, tried: ["GET /", "Client Fing/12.4"] }] },
    ],
  }),
  "/status/incidents": () => {
    const signal = (time, source, kind, subject, text, severity, more) => ({ time: ago(time), last: ago(time), source, kind, subject, text, severity, active: true, count: 1, ...more });
    const incident = (id, title, severity, category, cause, affected, started, signals, more) => ({ id, title, severity, category, cause, affected, started: ago(started), last: ago(started - 2), state: "open", decision: "alert", reasons: ["It is critical"], signals, ...more });
    return {
      enabled: true, measurements: 24, learned: 24, patterns: 61, logsLearnedAt: ago(20 * day),
      incidents: [
        incident("k3v9q2m7xw4a", "Monitor web-shop is down", "warning", "service", "Commit 41 by anna came 3 minutes before and changed something that this depends on", [], 12,
          [signal(12, "event", "monitor-down", "Monitor web-shop", "Monitor web-shop is down: The server answers with 503", "warning"), signal(9, "log", "log-burst", "Service reverse-proxy", "no server of the pool shop answers", "warning", { count: 3, value: 64, usual: 2 })],
          { reasons: ["It began after a commit that changed something it depends on"], commit: { version: 41, previous: 40, user: "anna", comment: "New address for the shop", time: ago(15), related: true } }),
        incident("h6d4z9y3sj7u", "The file system /var is 82% full and is full in about 5 days if it goes on like this", "warning", "hardware", "Not known", [], 2 * day, [signal(2 * day, "forecast", "disk-fills", "This firewall", "The file system /var is 82% full and is full in about 5 days if it goes on like this", "warning")], { decision: "show", reasons: ["It is a fault, but not a critical one"] }),
        incident("p8c2n5t1rb6e", "The internet line eth0 does not work", "critical", "internet", "Interface eth0. Everything else here depends on it", ["Interface wg0", "Monitor internet", "Service dynamic-dns"], 3 * day,
          [signal(3 * day, "metric", "packet-loss", "Interface eth0", "Packet loss is 38%, usually 0%", "warning", { active: false, value: 38, usual: 0 }), signal(3 * day - 2, "event", "line-down", "Interface eth0", "The internet line eth0 does not work", "critical", { active: false })],
          { state: "resolved", ended: ago(3 * day - 21), verdict: "real" }),
      ],
    };
  },
  "/status/behaviour": () => ({
    enabled: true, waits: false, learnDays: 7,
    findings: [
      { id: "country-br-02:00:00:00:00:61", device: "02:00:00:00:00:61", name: "Door camera", address: "192.168.20.61", check: "country", text: "Door camera connected to Brazil for the first time (203.0.113.77, tcp 443). So far it only used Netherlands", first: ago(95), last: ago(4), quarantined: false },
      { id: "volume-02:00:00:00:00:10", device: "02:00:00:00:00:10", name: "nas", address: "192.168.1.10", check: "volume", text: "nas sent 38.2 GB to the internet in an hour. The most in an hour so far was 2.1 GB", first: ago(3 * day), last: ago(3 * day - 50), quarantined: false },
    ],
    devices: [
      { device: "02:00:00:00:00:61", name: "Door camera", address: "192.168.20.61", known: true, days: 30, since: ago(40 * day), last: ago(1), countries: ["NL"], hourBytes: 41e6, dayBytes: 620e6, contacts: 1 },
      { device: "02:00:00:00:00:20", name: "laptop", address: "192.168.1.20", known: true, days: 26, since: ago(40 * day), last: ago(1), countries: ["BE", "DE", "FR", "GB", "IE", "NL", "US"], hourBytes: 1.9e9, dayBytes: 4.2e9, contacts: 6 },
      { device: "02:00:00:00:00:10", name: "nas", address: "192.168.1.10", known: true, days: 30, since: ago(40 * day), last: ago(1), countries: ["DE", "NL"], hourBytes: 2.1e9, dayBytes: 9.8e9, contacts: 4 },
      { device: "02:00:00:00:00:44", name: "Ann's phone", address: "192.168.1.44", known: false, days: 3, since: ago(2 * day), last: ago(2), countries: ["IE", "NL", "US"], hourBytes: 210e6, dayBytes: 340e6, contacts: 2 },
    ],
  }),
  "/status/blocked": () => ({
    enabled: true,
    senders: [
      { address: "203.0.113.66", reason: "sign-in", text: "Repeated failed sign-ins", since: ago(7), until: ago(-53) },
      { address: "2001:db8:66:1::/64", reason: "manual", text: "Keeps trying", by: "admin", since: ago(190), until: ago(-1250) },
    ],
  }),
  "/status/devices": () => {
    const d = (last, address, name, kind, maker, more = {}) => {
      const other = address.startsWith("192.168.20.");
      return { mac: `02:00:00:00:00:${last}`, addresses: [address], name, kind, maker, interface: other ? "eth2" : "eth1", zone: other ? "things" : "inside", connected: true, firstSeen: ago(40 * day), lastSeen: ago(0), ...more };
    };
    return [
      d("10", "192.168.1.10", "nas", "server", "Synology", { link: { controller: "home", equipment: "Cupboard", port: "4" } }),
      d("20", "192.168.1.20", "laptop", "computer", "Apple", { system: "macos", model: "MacBookPro18,1", link: { controller: "home", equipment: "Living room", wifi: "Home" } }),
      d("31", "192.168.1.31", "television", "tv", "Sony", { system: "android", model: "BRAVIA 4K", link: { controller: "home", equipment: "Cupboard", port: "3" } }),
      d("44", "192.168.1.44", "Ann's phone", "phone", undefined, { system: "android", privateAddress: true, firstSeen: ago(90), link: { controller: "home", equipment: "Living room", wifi: "Home" } }),
      d("45", "192.168.1.45", "Office printer", "printer", "Brother", { model: "Brother HL-L2350DW", link: { controller: "garage", equipment: "garage", port: "ether2" } }),
      d("46", "192.168.1.46", "Game console", "console", "Nintendo", { connected: false, lastSeen: ago(2 * day) }),
      d("52", "192.168.20.14", "Kitchen speaker", "speaker", "Sonos", { model: "One" }),
      d("53", "192.168.20.15", "Front door", "camera", "Reolink"),
      d("54", "192.168.20.16", "Thermostat", "smart-home", "Espressif"),
    ];
  },
  "/status/devices/traffic": [
    { peer: "203.0.113.17", protocol: "udp", port: 443, app: "youtube", policy: "inside-to-internet", interface: "eth0", connections: 3, receiveBitsPerSecond: 12.1e6, sendBitsPerSecond: 0.2e6 },
    { peer: "192.168.1.10", peerName: "nas", peerMac: "02:00:00:00:00:10", protocol: "tcp", port: 445, interface: "eth1", connections: 1, receiveBitsPerSecond: 5.1e6, sendBitsPerSecond: 0.1e6 },
    { peer: "203.0.113.80", protocol: "tcp", port: 443, policy: "inside-to-internet", interface: "eth0", connections: 6, receiveBitsPerSecond: 0.3e6, sendBitsPerSecond: 0.01e6 },
  ],
  "/status/network-map": {
    lines: [{ interface: "eth0", type: "ethernet", zone: "outside", up: true, networks: ["198.51.100.10/24"] }],
    networks: [
      { interface: "eth1", type: "ethernet", zone: "inside", up: true, networks: ["192.168.1.1/24", "2001:db8:10::1/64"] },
      { interface: "eth2", type: "ethernet", zone: "things", up: true, networks: ["192.168.20.1/24"], equipment: ["switch-1"] },
    ],
    ports: [
      { port: "eth1", up: true, lldp: true, interfaces: ["eth1"] },
      { port: "eth2", up: true, lldp: true, interfaces: ["eth2"] },
    ],
    equipment: [
      { id: "02:00:00:00:01:01", name: "Cupboard", kind: "switch", model: "USW-24-PoE", address: "192.168.1.2", up: true, controller: "home", root: "eth1", sure: true, port: "1", devices: ["02:00:00:00:00:10", "02:00:00:00:00:31"] },
      { id: "02:00:00:00:01:09", name: "switch-1", kind: "switch", up: true, root: "eth2", sure: true, port: "port7", devices: [] },
      { id: "02:00:00:00:01:02", name: "Living room", kind: "access-point", model: "U7-Pro", address: "192.168.1.3", up: true, controller: "home", root: "eth1", sure: true, above: "02:00:00:00:01:01", abovePort: "2", port: "1", devices: ["02:00:00:00:00:20", "02:00:00:00:00:44"] },
      { id: "02:00:00:00:01:03", name: "garage", kind: "switch", model: "CRS310-8G+2S+", up: true, controller: "garage", root: "eth1", sure: true, above: "02:00:00:00:01:01", abovePort: "6", port: "ether1", devices: ["02:00:00:00:00:45"] },
    ],
  },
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
    { name: "admins", type: "static", live: false, origin: "Typed in the configuration", count: 1, entries: ["192.168.1.20"] },
    { name: "servers", type: "static", live: false, origin: "Typed in the configuration", count: 2, entries: ["192.168.1.10", "192.168.1.20-192.168.1.30"] },
    { name: "updates", type: "dns", live: true, origin: "DNS, by looking up updates.example.com", count: 2, entries: ["203.0.113.40", "2001:db8:40::1"], updated: ago(3) },
    { name: "quarantine", type: "dynamic", live: true, origin: "Filled by the policy block-scanners", count: 1, entries: ["192.168.1.77"], updated: ago(50) },
    { name: "nas", type: "static", live: false, origin: "Typed in the configuration", count: 1, entries: ["192.168.1.10"] },
    { name: "core-router", type: "static", live: false, origin: "Typed in the configuration", count: 1, entries: ["192.168.1.2"] },
    { name: "office", type: "static", live: false, origin: "IPAM, as a subnet", count: 1, entries: ["192.168.30.0/24"] },
    { name: "backup-server", type: "static", live: false, origin: "IPAM, in the subnet office", count: 1, entries: ["192.168.30.10"] },
    { name: "android-phones", type: "device", live: true, origin: "Device detection, which recognises them on the network", count: 1, entries: ["192.168.1.44"], hardware: ["02:00:00:00:00:44"], updated: ago(1) },
  ],
  "/changelog": {
    version: "0.1.0", seen: "0.1.0",
    releases: [
      {
        version: "0.1.0", url: "https://github.com/azrtydxb/Kuvryn-Guard/releases", date: "2025-12-01", new: false,
        text: "Policies can choose which kinds of websites they allow, and have downloads scanned for malware.",
        changes: [
          { text: "Web filters in policies: which websites they allow", url: "https://github.com/azrtydxb/Kuvryn-Guard/pull/107" },
          { text: "Scan downloads for malware", url: "https://github.com/azrtydxb/Kuvryn-Guard/pull/88" },
        ],
      },
      { version: "0.0.9", url: "https://github.com/azrtydxb/Kuvryn-Guard/releases", date: "2025-11-01", new: false, text: "Graphs and a live log.", changes: [] },
    ],
    modules: [
      {
        name: "dns-filter", title: "DNS filter (Nexora)", version: "e1e2b3e217a5", url: "https://github.com/azrtydxb/nexora/commits", time: "2025-11-28T15:01:00Z", seen: true,
        changes: [{ text: "Add DNS rebinding protection", url: "https://github.com/azrtydxb/nexora/pull/123", time: "2025-11-28T12:00:00Z", new: false }],
      },
    ],
  },
  "/status/updates": () => ({
    supported: true,
    systems: [
      { name: "a", version: "0.1.0", installed: ago(30 * day), state: "running" },
      { name: "b", version: "0.0.9", installed: ago(61 * day), state: "previous" },
    ],
    online: { version: "0.2.0", built: ago(2 * day), size: 912e6, newer: true },
    parts: [
      { kind: "firewall", name: "firewall", title: "Kuvryn Guard", version: "0.1.0", newer: "0.2.0", size: 912e6, checked: ago(90) },
      {
        kind: "base-os", name: "base-os", title: "Base OS (Debian and the kernel)", version: "Debian 13.2, Linux 6.12.57, packages of 2025-12-02", newer: "3 packages", size: 104e6, security: true,
        restart: "Parts of Debian are used after a restart", checked: ago(90),
        packages: [
          { name: "libssl3t64", from: "3.5.4-1~deb13u1", to: "3.5.4-1~deb13u2", security: true },
          { name: "linux-image-6.12.63+deb13-amd64", to: "6.12.63-1" },
          { name: "linux-image-amd64", from: "6.12.57-1", to: "6.12.63-1" },
        ],
      },
      { kind: "module", name: "dns-filter", title: "DNS filter (Nexora)", version: "e1e2b3e217a5", newer: "4f0c91d2ab37", size: 118e6, checked: ago(90) },
      { kind: "module", name: "ips", title: "Intrusion prevention (Suricata)", version: "8.0.9", checked: ago(90) },
      { kind: "module", name: "platform", title: "Kubernetes for modules (K3s)", version: "1.36.8+k3s1", checked: ago(90) },
      { kind: "catalog", name: "app-catalog", title: "App catalogue", version: ago(700).slice(0, 10), checked: ago(90) },
      { kind: "container", name: "web", title: "Container web", version: "docker.io/library/nginx:1.29", newer: "docker.io/library/nginx:1.30", checked: ago(90) },
    ],
    checked: ago(90),
    nextCheck: ago(-10 * 60),
    nextInstall: ago(-3 * day),
  }),
  "/status/drives": {
    supported: true, state: "single",
    drives: [
      { name: "sda", size: 256060514304, model: "Example SSD 256GB", serial: "EX256-0001", state: "system" },
      { name: "sdb", size: 256060514304, model: "Example SSD 256GB", serial: "EX256-0002", state: "free" },
    ],
  },
  "/audit": [
    { time: ago(4), user: "admin", address: "192.168.1.20", action: "Make the draft the running configuration", detail: "Guest network", ok: true },
    { time: ago(9), user: "admin", address: "192.168.1.20", action: "Replace the draft", ok: true },
    { time: ago(12), user: "admin", address: "192.168.1.20", action: "Sign in", ok: true },
    { time: ago(95), user: "k8s", token: "operator", address: "192.168.1.10", action: "Add or remove entries of a dynamic object", detail: "k8s-web", ok: true },
    { time: ago(310), user: "ann", address: "192.168.1.44", action: "Make the draft the running configuration", ok: false },
    { time: ago(312), user: "ann", address: "192.168.1.44", action: "Sign in", ok: true },
    { time: ago(1490), user: "admin", action: "Sign in", ok: true },
  ],
  "/status/alerts": () => [
    { time: ago(35), event: "link", message: "eth2 has no link" },
    { time: ago(2 * day), event: "commit", message: "admin committed version 12" },
  ],
  "/status/vpn": () => [
    {
      interface: "vpn0", type: "wireguard", publicKey: "ExampleKeyOfThisFirewallDoNotUseAAAAAAAAAAA=",
      peers: [],
    },
    {
      interface: "provider0", type: "wireguard", publicKey: "ExampleKeyOfThisFirewallDoNotUseBBBBBBBBBBB=",
      peers: [{ name: "nl1", connected: true, endpoint: "203.0.113.20:51820", addresses: ["0.0.0.0/0"], since: ago(1), rxBytes: 8.4e9, txBytes: 310e6 }],
    },
    {
      interface: "office0", type: "openvpn", addresses: ["10.71.0.6"], offered: ["10.70.0.0/16"],
      peers: [{ name: "vpn.example.net:1194", connected: true, endpoint: "198.51.100.40:1194", addresses: ["10.70.0.0/16"], since: ago(95), rxBytes: 1.2e9, txBytes: 88e6 }],
    },
    {
      interface: "zt0", type: "zerotier", nodeId: "1c33c1ced0", addresses: ["10.147.17.1/24"],
      peers: [{ name: "8056c2e21c (controller)", connected: true, endpoint: "203.0.113.30:9993", addresses: [], rxBytes: 0, txBytes: 0 }],
    },
    {
      interface: "ng0", type: "ngrok",
      peers: [{ name: "wiki", connected: true, endpoint: "https://wiki.example.com", addresses: [], rxBytes: 21e6, txBytes: 640e6 }],
    },
  ],
  "/web-filter/categories": () => {
    const list = (name, title, description, domains) => ({ name, title, description, used: !!domains, ...(domains ? { domains, updated: ago(180) } : {}) });
    return {
      credit: "IPFire Domain Blocklist by the IPFire project. Free to use under CC BY-SA 4.0",
      terms: "https://www.ipfire.org/dbl",
      categories: [
        list("porn", "Adult", "Pornography and other sexual content", 306314),
        list("violence", "Violence", "Extreme violence and gore", 295),
        list("gambling", "Gambling", "Casinos, betting and lotteries", 150020),
        list("social", "Social networks", "Such as Facebook, Instagram and TikTok"),
        list("malware", "Malware", "Websites that spread harmful software or control it", 194876),
        list("phishing", "Phishing", "Fake websites that steal passwords", 454564),
      ],
    };
  },
  "/status/published": () => balancers().backends,
  "/status/load-balancers": () => balancers(),
  "/status/web-firewall": { running: true, services: [{ name: "shop", mode: "detect", inspected: 18230, suspicious: 6, blocked: 0 }] },
  "/status/antivirus": () => ({ active: true, ready: true, version: "1.4.3", signatures: "27860", signaturesFrom: ago(400), scanned: 48210, found: 2, stopped: 2, skipped: 14, failed: 0 }),
  "/status/tenant-restrictions": () => {
    const service = (service, state, reason, devices = []) => ({ service, state, ...(reason && { reason }), hosts: [], devices });
    return [
      {
        name: "office-accounts",
        services: [
          service("google", "enforced"),
          service("microsoft", "enforced"),
          service("slack", "partial", "Some connections could not be decrypted", [{ source: "192.168.1.34", host: "slack.com", until: ago(-20 * 60), reason: "The device refuses the certificate" }]),
          service("github", "disabled"),
        ],
      },
    ];
  },
  "/status/proxy": () => ({
    active: true, running: true, refused: 12, failed: 31,
    protocols: [{ protocol: "http", port: 3128, open: 14, total: 8204 }, { protocol: "socks", port: 1080, open: 2, total: 96 }, { protocol: "ftp", port: 2121, open: 0, total: 7 }],
    clients: [{ address: "192.168.1.21", open: 13, total: 7911, seen: ago(0) }, { address: "192.168.1.34", open: 3, total: 396, seen: ago(6) }],
  }),
  "/status/portal": () => ({
    enabled: true, running: true, address: "https://vpn.example.com/",
    users: [
      { user: "ann", address: "198.51.100.24", since: ago(14), until: ago(14 - 12 * 60), apps: 3 },
      { user: "carl", source: "google", address: "203.0.113.90", since: ago(190), until: ago(190 - 12 * 60), apps: 1 },
    ],
    sessions: [{ user: "ann", app: "office-pc", kind: "vnc", started: ago(3) }, { user: "ann", app: "web", kind: "files", started: ago(1) }],
  }),
  "/status/visitors": () => [
    { user: "ann", source: "google", address: "198.51.100.24", since: ago(14), until: ago(14 - 12 * 60), servers: ["photos", "wiki"] },
    { user: "tom", address: "203.0.113.90", since: ago(190), until: ago(190 - 12 * 60), servers: ["wiki"] },
  ],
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
      {
        id: 9, time: ago(0), kind: "connection", action: "allow", policy: "inside-to-internet", keyword: "debug1", protocol: "tcp", source: "192.168.1.52", sourcePort: 50771, destination: "203.0.113.90", destinationPort: 443, app: "web", serverName: "play.games.example", site: "games.example",
        device: "02:00:00:00:00:52", deviceName: "tablet", user: "ben", country: "US", from: "inside", to: "outside", direction: "out", in: "eth1", out: "eth0",
      },
      { id: 8, time: ago(0), kind: "connection", action: "allow", policy: "inside-to-internet", protocol: "tcp", source: "192.168.1.31", sourcePort: 41822, destination: "203.0.113.17", destinationPort: 443, app: "netflix", serverName: "www.netflix.com", site: "netflix.com", device: "02:00:00:00:00:31", deviceName: "television", country: "NL", from: "inside", to: "outside", direction: "out", in: "eth1", out: "eth0" },
      { id: 7, time: ago(1), kind: "policy", action: "allow", policy: "inside-to-internet", protocol: "tcp", source: "192.168.1.20", sourcePort: 50112, destination: "203.0.113.80", destinationPort: 443, app: "web", serverName: "www.example.com", in: "eth1", out: "eth0" },
      {
        id: 6, time: ago(4), kind: "web", action: "alert", service: "shop", request: "GET /search", source: "203.0.113.66", reference: "k7d2m9xq", signature: "SQL Injection Attack Detected via libinjection", signatureId: "942100", severity: "critical",
        findings: [{ rule: 942100, message: "SQL Injection Attack Detected via libinjection", severity: "critical", place: "parameter", field: "q", category: "SQL injection" }],
      },
      { id: 5, time: ago(6), kind: "policy", action: "reject", policy: "no-servers", protocol: "tcp", source: "192.168.20.14", sourcePort: 40110, destination: "192.168.1.10", destinationPort: 445, in: "eth2", out: "eth1" },
      { id: 4, time: ago(12), kind: "policy", action: "deny", protocol: "tcp", source: "203.0.113.9", sourcePort: 51515, destination: "198.51.100.10", destinationPort: 23, in: "eth0" },
      { id: 3, time: ago(15), kind: "ips", action: "block", policy: "inside-to-internet", protocol: "tcp", source: "192.168.1.52", sourcePort: 50231, destination: "203.0.113.66", destinationPort: 80, application: "http", signature: "ET MALWARE Known botnet check-in", signatureId: "2019401", severity: "critical", category: "Malware command and control", in: "eth1", out: "eth0" },
      { id: 2, time: ago(31), kind: "ips", action: "alert", policy: "inside-to-internet", protocol: "tcp", source: "192.168.1.20", sourcePort: 49822, destination: "203.0.113.90", destinationPort: 443, application: "tls", signature: "ET POLICY Self-signed certificate of a remote desktop tool", signatureId: "2027865", severity: "minor", category: "Policy", in: "eth1", out: "eth0" },
      ...said,
    ]
      .filter((e) => (query.get("kind") ? e.kind === query.get("kind") : e.kind !== "service"))
      .filter((e) => !query.get("part") || e.part === query.get("part"))
      .filter((e) => fits(query.get("search"), (f) => [String({ port: e.destinationPort, device: e.deviceName, action: e.action }[f] ?? e[f] ?? "none"), ...(f === "action" && blocked.includes(e.action) ? ["blocked"] : [])])),
  "/vpn/phones": { address: "home.example.com", ready: false, warnings: [], zone: "inside" },
  "/status/modules": [
    { name: "platform", description: "Runs the modules and your own containers", state: "running", version: "0.1.0" },
    { name: "ips", description: "Looks for attacks in the traffic of policies that ask for it", state: "running", version: "0.1.0" },
    { name: "antivirus", description: "Scans downloads for malware, for policies that ask for it", state: "running", version: "1.4.3" },
    { name: "dns-filter", description: "Blocks unwanted names for the zones with dns access", state: "off", message: "Not used by the configuration" },
    { name: "ai-gateway", description: "One address for AI services, with limits for each person and device", state: "running", version: "0.1.0" },
    { name: "backup", description: "Stores the data of containers and virtual machines elsewhere", state: "off", message: "Not used by the configuration" },
  ],
  "/status/time/ports": [
    { interface: "eth0", hardware: true, software: true, clock: "/dev/ptp0" },
    { interface: "eth1", hardware: true, software: true, clock: "/dev/ptp1" },
    { interface: "eth2", hardware: true, software: true, clock: "/dev/ptp2" },
    { interface: "eth3", hardware: true, software: true, clock: "/dev/ptp3" },
    { interface: "eth4", hardware: false, software: true },
  ],
  "/status/time/devices": [
    { path: "/dev/ttyACM0", kind: "gps", label: "u-blox GNSS receiver" },
    { path: "/dev/ttyS1", kind: "gps", label: "Serial port" },
  ],
  "/status/time": {
    answers: true, synchronized: true, source: "roof", stratum: 1, offsetSeconds: 1.2e-6, accuracySeconds: 6.1e-5, serving: true, requests: 1834, dropped: 0,
    sources: [
      { name: "roof", state: "spare", stratum: 0, answered: 8, offsetSeconds: -0.082, errorSeconds: 0.51, lastSeconds: 4 },
      { name: "roof", pulse: true, state: "followed", stratum: 0, answered: 8, offsetSeconds: 1.4e-6, errorSeconds: 8e-6, lastSeconds: 4 },
      { name: "time.cloudflare.com", address: "203.0.113.123", state: "spare", stratum: 3, answered: 8, offsetSeconds: 0.0004, errorSeconds: 0.006, lastSeconds: 41, authenticated: "nts" },
    ],
    receivers: [{ name: "roof", device: "/dev/ttyACM0", connected: true, working: true, satellites: 11, inView: 19, pulse: true }],
    ptp: [
      { interface: "eth2", role: "client", source: "studio", stamps: "hardware", clock: "/dev/ptp2", state: "following", server: "0200c0.fffe.a80014", serverClass: 6, steps: 1, offsetSeconds: -38e-9, delaySeconds: 412e-9 },
      { interface: "eth1", role: "server", stamps: "hardware", clock: "/dev/ptp1", state: "serving", server: "020000.fffe.000002", serverClass: 6, requests: 86213 },
    ],
    clients: [
      { address: "192.168.1.20", requests: 412, dropped: 0, lastSeconds: 12 },
      { address: "192.168.1.31", requests: 388, dropped: 0, lastSeconds: 55 },
    ],
  },
  "/status/telemetry": () => [
    { name: "siem", type: "log-server", state: "working", sent: 48211, lost: 0, lastSent: ago(0) },
    { name: "ntop", type: "flow-collector", state: "working", sent: 90377, lost: 0, lastSent: ago(0) },
  ],
};

// Only for the pictures of the dashboards, which show a bit of everything. The pages
// about these features show what the service itself says.
/** Routes of a firewall with two VRFs, and enough of their search for the pictures. */
const routed = [
  ["main", "0.0.0.0/0", "static", "198.51.100.1", "eth0"], ["main", "10.9.0.0/24", "ospf", "192.168.1.2", "eth1", 110, 20, 93000], ["main", "10.20.0.0/24", "bgp", "192.0.2.1", "eth2", 20, 0, 8110],
  ["main", "10.20.1.0/24", "bgp", "192.0.2.1", "eth2", 20, 0, 8110], ["main", "10.20.1.0/24", "ospf", "192.168.1.2", "eth1", 110, 30, 93000, false], ["main", "10.30.0.0/24", "bgp", "192.0.2.1", "eth2", 20, 0, 640],
  ["main", "192.0.2.0/24", "connected", "", "eth2"], ["main", "192.0.2.2/32", "local", "", "eth2"], ["main", "192.168.1.0/24", "connected", "", "eth1"], ["main", "198.51.100.0/24", "connected", "", "eth0"], ["main", "2001:db8:1::/64", "connected", "", "eth1"],
  ["lab", "0.0.0.0/0", "static", "10.77.0.1", "eth3"], ["lab", "10.77.0.0/24", "connected", "", "eth3"], ["lab", "10.78.0.0/24", "static", "10.77.0.9", "eth3", , 50],
].map(([table, destination, protocol, gateway, name, distance, metric, ageSeconds, used = true]) => ({ table, destination, protocol, used, distance, metric, ageSeconds, hops: [{ ...(gateway && { gateway }), interface: name, active: true }] }));
function routingTable(query) {
  const only = /protocol:([a-z,-]+)/.exec(query.get("search") ?? "")?.[1].split(",");
  const routes = routed.filter((r) => (!query.get("table") || r.table === query.get("table")) && (!only || only.includes(r.protocol)));
  const count = (key, of) => Object.entries(Object.groupBy(of, (r) => r[key])).map(([value, l]) => ({ value, count: l.length })).sort((a, b) => b.count - a.count);
  return { total: routes.length, complete: true, routes: routes.slice(0, Number(query.get("limit") ?? 1000)), tables: count("table", routed), top: [{ field: "protocol", values: count("protocol", routes) }] };
}
const quarters = Array.from({ length: 24 }, (_, i) => i);
export const more = {
  "/status/routes": routingTable,
  "/status/internet-lines": () => ({
    lines: [{ interface: "eth0", measured: true, up: true, milliseconds: 6.2, lossPercent: 0, availablePercent: 99.98, outages: 1 }],
    outages: [{ interface: "eth0", start: ago(6 * day), end: ago(6 * day - 9) }],
    tests: [0, 1, 2, 3].map((d, i) => ({ interface: "eth0", time: ago(d * day + 300), downloadMbit: 934 - i * 3, uploadMbit: 918 + i * 2, milliseconds: 6.1, server: "Example", scheduled: true, shaped: false, busy: false })),
  }),
  "/status/address-plan": () => ({
    subnets: [["home", "192.168.1.0/24", 254, 61], ["guest", "192.168.20.0/24", 254, 18], ["cameras", "192.168.30.0/28", 14, 12], ["servers", "192.168.40.0/26", 62, 9]].map(([name, prefix, total, used]) => ({ name, prefix, depth: 0, firewalls: [], available: true, total, used, usedPercent: Math.round((used / total) * 100), uses: [] })),
    warnings: [],
  }),
  "/status/watchdog": () => ({
    hang: { state: "active", device: "SP5100 TCO timer", hardware: true },
    restarts: 0,
    rules: [
      { name: "line", state: "good", since: ago(300), attempts: 1, lastAction: "restart the interface dsl", lastActionAt: ago(302) },
      { name: "home-assistant", state: "good", since: ago(9000), attempts: 0 },
    ],
  }),
  "/status/monitors": () => [
    { name: "internet", up: true, tested: true, since: ago(6 * day), lastTest: ago(0), milliseconds: 6.2 },
    { name: "nas", up: true, tested: true, since: ago(12 * day), lastTest: ago(0), milliseconds: 0.4 },
    { name: "web-shop", up: false, tested: true, since: ago(12), lastTest: ago(0), error: "The server answers with 503" },
  ],
  "/status/threats": () => ({
    active: true,
    lists: [{ name: "spamhaus-drop", entries: 1580, updated: ago(200), packetsIn: 1284, packetsOut: 3 }, { name: "feodo", entries: 412, updated: ago(200), packetsIn: 12, packetsOut: 1 }],
    hours: wave(24, 20, 130).map((n, i) => ({ time: ago((23 - i) * 60), packetsIn: Math.round(n), packetsOut: i === 15 ? 4 : 0 })),
    devices: [{ address: "192.168.1.52", destination: "203.0.113.66", list: "feodo", attempts: 4, last: ago(500) }],
    ports: [{ name: "eth0", early: true }],
  }),
  "/status/ips": () => ({
    engines: [{ mode: "detect", running: true, signatures: 57932, blocking: 0 }],
    sources: [{ name: "emerging-threats", signatures: 49812, updated: ago(200), added: 46, changed: ago(200) }, { name: "sslbl", signatures: 8120, updated: ago(200), added: 12, changed: ago(1640) }],
    categories: [["botcc", 212, 212], ["exploit", 2110, 1904], ["games", 91, 0], ["malware", 28410, 25122], ["p2p", 148, 0], ["phishing", 6120, 5874], ["policy", 702, 0], ["sslbl", 8120, 8120]].map(([name, signatures, blocking]) => ({ name, signatures, blocking, sources: [name === "sslbl" ? "sslbl" : "emerging-threats"] })),
  }),
  "/status/threat-center": () => ({
    since: ago(day), total: 1318, blocked: 1296,
    hours: wave(24, 20, 110).map((n, i) => ({ value: ago((23 - i) * 60), total: Math.round(n) + (i % 7 === 3 ? 6 : 0), blocked: Math.round(n) })),
    sources: [["reputation", 1188, 1188], ["ips", 61, 39], ["dns", 44, 44], ["blocklist", 17, 17], ["honeypot", 8, 8]].map(([value, total, blocked]) => ({ value, total, blocked })),
    devices: [["192.168.1.52", "television", 31, 31], ["192.168.1.20", "ben-laptop", 19, 11], ["192.168.20.14", "guest phone", 9, 9]].map(([value, label, total, blocked]) => ({ value, label, total, blocked })),
    countries: [["NL", 402], ["US", 377], ["CN", 198], ["RU", 121], ["BR", 64]].map(([value, total]) => ({ value, total, blocked: total })),
    threats: [["Address on spamhaus-drop", 811, 811], ["Address on dshield", 377, 377], ["ET MALWARE Known botnet check-in", 23, 23], ["ET POLICY Remote desktop tool", 14, 0]].map(([value, total, blocked]) => ({ value, total, blocked })),
  }),
  "/status/threat-center/events": () => [
    { id: "ips-3", time: ago(1), source: "ips", blocked: true, title: "ET MALWARE Known botnet check-in", severity: "critical", category: "malware", signature: "2019401", device: "192.168.1.52", deviceName: "television", remote: "203.0.113.66", country: "NL", outward: true, policy: "inside-to-internet", port: "tcp 80", event: 3 },
    { id: "rep-9", time: ago(2), source: "reputation", blocked: true, title: "Address on spamhaus-drop", list: "spamhaus-drop", remote: "198.51.100.23", country: "US", outward: false, port: "tcp 23", event: 9 },
    { id: "dns-1", time: ago(6), source: "dns", blocked: true, title: "login-parcel.example", category: "phishing", domain: "login-parcel.example", device: "192.168.20.14", deviceName: "guest phone", outward: true },
    { id: "ips-2", time: ago(31), source: "ips", blocked: false, title: "ET POLICY Remote desktop tool", severity: "minor", category: "policy", signature: "2027865", device: "192.168.1.20", deviceName: "ben-laptop", remote: "203.0.113.90", country: "US", outward: true, policy: "inside-to-internet", port: "tcp 443", event: 2 },
  ],
  "/status/threat-center/sources": () => [
    { kind: "signatures", name: "standard", title: "Emerging Threats Open", catalog: "emerging-threats", entries: 49812, used: true, updated: ago(200), added: 46, changed: ago(200) },
    { kind: "signatures", name: "sslbl", title: "SSLBL", catalog: "sslbl", entries: 8120, used: true, updated: ago(200), added: 12, changed: ago(1640) },
    { kind: "addresses", name: "spamhaus-drop", title: "Spamhaus DROP", catalog: "spamhaus-drop", entries: 1580, used: true, updated: ago(200) },
    { kind: "domains", name: "malware", title: "Malware", entries: 214300, used: true, updated: ago(95) },
  ],
  "/status/security-check": () => ({
    score: 86,
    checks: quarters.map((i) => ({ name: `check-${i}`, area: ["access", "traffic", "protection", "upkeep"][i % 4], title: `Check ${i}`, importance: ["high", "medium", "low"][i % 3], state: [5, 10, 17].includes(i) ? "failed" : "passed" })),
    findings: [
      ["two-factor", "high", "Administrators sign in without a second factor", ""], ["old-policy", "medium", "The policy camera was never used in 40 days", ""], ["backup", "low", "There is no backup outside of this firewall", ""],
    ].map(([id, importance, title, text]) => ({ id, check: id, kind: id === "old-policy" ? "policy" : "security", importance, title, text })),
  }),
  "/status/central": () => ({
    role: "server", managed: [],
    firewalls: [["antwerp", true, "192.0.2.10"], ["ghent", true, "192.0.2.20"], ["warehouse", false, "192.0.2.30"]].map(([name, connected, address], i) => ({ name, connected, address, hostname: `fw-${name}`, softwareVersion: "0.1.0", inSync: i !== 1, lastContact: ago(connected ? 0 : 95), version: 12, zones: ["inside", "internet"] })),
  }),
  "/status/cluster": () => ({
    self: "kvguard",
    members: [{ name: "kvguard", online: true, inSync: true, standby: false, active: ["inside"], failedPorts: [], softwareVersion: "0.1.0" }, { name: "kvguard-2", online: true, inSync: true, standby: true, active: [], failedPorts: [], softwareVersion: "0.1.0", lastContact: ago(0) }],
  }),
};

/** A list of the DNS filter. */
const list = (name, title, entries, license, more = {}) => ({ name, title, used: true, entries, updated: ago(95), license, ...more });

/** What a container or virtual machine keeps, which goes with it. */
export const removal = (name) => ({ data: [{ name, bytes: 21.5e9, usedBytes: 1.9e9, machine: true, inUse: true }], backups: 3 });

/** A short recording of a terminal. */
export const cast = [
  { version: 2, width: 100, height: 22 },
  [0.2, "o", "root@nas:~# "],
  [0.9, "o", "systemctl status nginx --no-pager\r\n"],
  [1.2, "o", "\u001b[32m●\u001b[0m nginx.service - A high performance web server\r\n     Loaded: loaded (/lib/systemd/system/nginx.service; enabled)\r\n     Active: \u001b[32mactive (running)\u001b[0m since Mon 2026-06-01 08:12:44 UTC\r\n   Main PID: 812 (nginx)\r\n\r\nroot@nas:~# "],
  [6, "o", "df -h /srv\r\nFilesystem      Size  Used Avail Use% Mounted on\r\n/dev/sda1       7.3T  4.1T  3.2T  57% /srv\r\nroot@nas:~# "],
  [14, "o", "exit\r\n"],
].map((x) => JSON.stringify(x)).join("\n") + "\n";

/** What only the pages of one document show. Elsewhere these parts are off, as in the configuration. */
export const inDoc = {
  "threat-center": more,
  "threat-blocking": {
    "/status/threats": () => ({
      active: true, devices: [{ address: "192.168.1.52", destination: "203.0.113.66", list: "attackers", attempts: 4, last: ago(500) }], ports: [{ name: "eth0", early: true }],
      lists: [], hours: wave(24, 20, 130).map((n, i) => ({ time: ago((23 - i) * 60), packetsIn: Math.round(n), packetsOut: i === 15 ? 4 : 0 })),
    }),
    "/status/threat-center/sources": () => [
      { kind: "addresses", name: "drop", title: "Spamhaus DROP", catalog: "spamhaus-drop", entries: 1580, used: true, updated: ago(200), next: ago(-1240), hits: 1287, unique: 1402, overlap: [{ list: "partners", entries: 178 }] },
      { kind: "addresses", name: "attackers", title: "DShield", catalog: "dshield", entries: 20, used: true, updated: ago(40), next: ago(-20), hits: 377, unique: 1, overlap: [{ list: "drop", entries: 19 }] },
      { kind: "addresses", name: "partners", entries: 9312, used: true, updated: ago(35), next: ago(-25), hits: 64, unique: 9120, overlap: [], hints: ["9.9.9.9 is in it, a public DNS server that many devices use"] },
    ],
    "/threat-lookup": () => ({
      value: "198.51.100.23", kind: "address", verdict: "blocked", by: "drop", country: "US", searched: 29,
      matches: [
        { kind: "addresses", list: "drop", title: "Spamhaus DROP", entry: "198.51.100.0/24", used: true, action: "block" },
        { kind: "addresses", list: "partners", entry: "198.51.100.23", since: ago(3 * day), used: true, action: "log" },
        { kind: "signatures", list: "emerging-threats", title: "emerging-threats", entry: "ET 3CORESec Poor Reputation IP group 12", signature: "2525011", category: "3coresec", used: true, action: "alert" },
      ],
      hits: [{ id: "rep-9", time: ago(2), source: "reputation", blocked: true, title: "Address on the list drop", list: "drop", remote: "198.51.100.23", country: "US", outward: false, port: "tcp 23", event: 9 }],
    }),
  },
  "intrusion-prevention": { "/status/ips": more["/status/ips"] },
  "virtual-machines": {
    "/status/container-data": () => [
      { name: "debian", bytes: 21.5e9, usedBytes: 1.9e9, machine: true, inUse: true },
      { name: "home-assistant-os", bytes: 53.7e9, usedBytes: 6.8e9, machine: true, inUse: false },
      { name: "wiki", bytes: 312e6, usedBytes: 312e6, machine: false, inUse: false },
    ],
  },
  "ssh-bastion": {
    "/status/bastion": () => ({
      enabled: true, running: true,
      publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOfTheBastionForServersInside00 kvguard-bastion",
      authority: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleAuthorityOfTheBastionForServers kvguard-authority",
      fingerprint: "SHA256:dGhpcyBpcyBvbmx5IGFuIGV4YW1wbGUgb2YgYSBrZXk",
      requests: [{ id: "k3v9x2m7q4ab", user: "ann", address: "198.51.100.24", server: "billing", kind: "shell", asked: ago(1) }],
      sessions: [
        { id: "a", user: "ann", address: "198.51.100.24", server: "nas", kind: "shell", started: ago(12), recorded: true },
        { id: "b", user: "ben", address: "203.0.113.90", server: "web", kind: "shell", started: ago(25), recorded: false, portal: true, until: ago(-35) },
      ],
      hostKeys: [],
    }),
    "/status/bastion/recordings": () => [
      { id: "c", user: "ann", address: "198.51.100.24", server: "nas", started: ago(200), seconds: 14, size: 812 },
      { id: "d", user: "ben", address: "203.0.113.90", server: "web", command: "apt list --upgradable", started: ago(1500), seconds: 3, size: 2210 },
    ],
  },
  "api-access": {
    "/status/api": { port: 4443, zones: ["lab"], mcp: true, mcpPath: "/mcp", sections: [{ name: "policies", word: "policy" }, { name: "addresses", word: "address" }] },
    "/users": () => {
      const at = (days) => new Date(Date.now() + days * 864e5).toISOString();
      return [
        { name: "admin", role: "admin", groups: [], password: true, twoFactor: true, sessions: 1, tokens: [
          { name: "claude-code", client: "https://claude.ai/oauth/claude-code-client-metadata", description: "Claude Code on my laptop", approval: true, requestsPerMinute: 300, expires: at(81), lastUsed: at(-0.01), lastAddress: "192.168.1.34", requests: 1204 },
          { name: "terraform", role: "operator", sections: ["policies", "addresses"], sources: ["192.168.1.20"], requestsPerMinute: 300, expires: at(60), lastUsed: at(-0.4), lastAddress: "192.168.1.20", requests: 8311 },
        ] },
        { name: "monitoring", role: "viewer", groups: [], password: false, twoFactor: false, sessions: 0, tokens: [{ name: "prometheus", role: "metrics", sources: ["192.168.1.21"], expires: at(5), lastUsed: at(-0.001), lastAddress: "192.168.1.21", requests: 412770 }] },
      ];
    },
    "/change-requests": () => [
      { id: 4, state: "open", title: "Let the printer reach the lab", reason: "The scan folder moved to the server in the lab.", user: "admin", token: "claude-code", created: new Date(Date.now() - 6e5).toISOString(), commands: ["set zone lab access ping"], warnings: [], changes: [{ path: ["zones", "lab", "access"], kind: "added", after: "ping" }] },
      { id: 3, state: "applied", title: "Name the networks of the lab", user: "admin", token: "terraform", created: new Date(Date.now() - 9e7).toISOString(), commands: [], warnings: [], changes: [{ path: ["zones", "lab", "description"], kind: "added", after: "Lab" }], decidedBy: "admin", decided: new Date(Date.now() - 8e7).toISOString(), version: 12 },
    ],
  },
  routing: { "/status/routes": routingTable },
  kubernetes: {
    "/status/kubernetes": () => {
      const service = (namespace, name, port, ready) => ({ namespace, name, ports: [{ name: "http", port, ready, reach: ["node-port", "pod"] }] });
      const route = (kind, name, host, service, more) => ({ kind, namespace: "shop", name, host, path: "/", service, accepted: true, reverseProxy: "cluster", addresses: ["198.51.100.10"], ...more });
      return [
        { name: "firewall", connected: true, services: [], routes: [] },
        {
          name: "home", connected: true, updated: ago(0), operator: "0.4.0",
          services: [service("monitoring", "grafana", 3000, 1), service("shop", "api", 8080, 2), service("shop", "web", 80, 3)],
          routes: [
            route("Ingress", "shop", "shop.apps.example.com", "web"),
            route("HTTPRoute", "api", "api.apps.example.com", "api"),
            route("Ingress", "bank", "bank.example.net", "web", { accepted: false, reverseProxy: undefined, addresses: undefined, message: "The name is not among the host names that the reverse proxy on the firewall allows" }),
          ],
        },
      ];
    },
  },
  "vm-backup": {
    "/status/modules": [
      { name: "platform", description: "Runs the modules and your own containers", state: "running", version: "0.1.0" },
      { name: "backup", description: "Stores the data of containers and virtual machines elsewhere", state: "running", version: "0.1.0" },
    ],
  },
  "turning-off": {
    "/status/switched": () => [{ path: ["interfaces", "guest"], on: false, by: "schedule night", time: new Date().toISOString() }],
  },
  "dns-filtering": {
    "/status/modules": [
      { name: "platform", description: "Runs the modules and your own containers", state: "running", version: "0.1.0" },
      { name: "dns-filter", description: "Blocks unwanted names for the zones with dns access", state: "running", version: "0.1.0" },
    ],
    "/status/dns-filter": { enabled: true, filtering: true, screens: true, settled: true },
    "/status/dns-filter/lists": () => ({
      categories: [
        { name: "malware", title: "Malware", description: "", lists: [list("hagezi-tif", "HaGeZi Threat Intelligence", 642118, "GPL-3.0"), list("urlhaus", "URLhaus", 1204, "CC0"), list("dandelion", "DandelionSprout", 11820, "Dandelicence", { notCommercial: true })] },
        { name: "ads-tracking", title: "Advertising", description: "", lists: [list("hagezi-pro", "HaGeZi Pro", 231406, "GPL-3.0")] },
        { name: "adult", title: "Adult", description: "", lists: [list("oisd-nsfw", "OISD NSFW", 389002, "GPL-3.0")] },
      ],
      lists: [list("mine", "mine", 312, undefined, { url: "https://example.com/names.txt" })],
    }),
    "/status/dns-filter/activity": () => ({
      from: ago(60), stepSeconds: 60,
      questions: wave(60, 40, 190, 3).map(Math.round), blocked: wave(60, 4, 31, 5).map(Math.round), cached: wave(60, 0.55, 0.85, 2), milliseconds: wave(60, 4, 19, 8),
      totalQuestions: 6904, totalBlocked: 1012,
      names: [["www.example.com", 611], ["api.example.net", 420], ["time.example.org", 288], ["mail.example.com", 171], ["cdn.example.net", 96]].map(([key, count]) => ({ key, count })),
      blockedNames: [["ads.example.com", 388], ["metrics.example.net", 241], ["tracker.example.org", 140], ["casino.example", 22]].map(([key, count]) => ({ key, count })),
      devices: [["192.168.1.24", 2810, "television"], ["192.168.1.20", 1904, "laptop"], ["192.168.1.34", 1102, "tablet"], ["192.168.1.10", 540, "nas"]].map(([key, count, name]) => ({ key, count, name })),
      categories: [["ads-tracking", 930], ["adult", 61], ["malware", 21]].map(([key, count]) => ({ key, count })),
    }),
    "/status/dns-filter/questions": () => ({
      questions: [
        ["192.168.1.24", "television", "ads.example.com", "A", "blocked", { category: "ads-tracking", by: "hagezi-pro", rule: "ads.example.com" }],
        ["192.168.1.20", "laptop", "www.example.com", "AAAA", "answered", { cached: true }],
        ["192.168.1.34", "tablet", "video.example.net", "A", "answered", { group: "kids", server: "firewall" }],
        ["192.168.1.34", "tablet", "casino.example", "A", "blocked", { category: "adult", group: "kids", by: "oisd-nsfw", rule: "casino.example" }],
        ["192.168.1.20", "laptop", "api.example.net", "HTTPS", "answered", { server: "firewall" }],
        ["192.168.1.10", "nas", "old.example.org", "A", "failed", { code: "SERVFAIL" }],
        ["192.168.1.24", "television", "metrics.example.net", "A", "blocked", { category: "ads-tracking", by: "hagezi-pro", rule: "example.net" }],
      ].map(([device, deviceName, name, type, result, more], i) => ({ time: ago(0.2 + i * 0.3), device, deviceName, name, type, result, code: "NOERROR", cached: false, milliseconds: result === "blocked" ? 0.1 : 3.4 + 2 * i, ...more })),
      next: "more",
    }),
    "/status/dns-finds": () => [{ kind: "tunnel", device: "192.168.1.34", domain: "t.example.net", first: ago(44), last: ago(3), names: 412, samples: ["mzxw6ytboi.t.example.net", "nbswy3dpeb.t.example.net"] }],
    "/status/dns-filter/zones": () => ({ zones: [{ name: "house.example", kind: "primary", serial: 2027010101, signed: false }] }),
  },
  "ai-gateway": {
    "/status/ai-gateway": { enabled: true, working: true, screens: true, settled: true },
    "/status/ai-gateway/prompt-classes": [{ name: "code", examples: 2, recognized: 1, trust: 1 }, { name: "everyday", examples: 2, recognized: 1, trust: 1 }],
    "/status/ai-gateway/usage": () => {
      const of = (rows) => rows.map(([key, requests, inputTokens, outputTokens, dollars]) => ({ key, requests, inputTokens, outputTokens, dollars }));
      return {
        from: ago(day), stepSeconds: 900,
        requests: wave(96, 0, 14, 3).map(Math.round), failed: wave(96, -2, 1, 4).map((x) => Math.max(0, Math.round(x))), refused: wave(96, -3, 1.4, 6).map((x) => Math.max(0, Math.round(x))),
        tokens: wave(96, 2000, 96000, 3).map(Math.round), dollars: wave(96, 0.004, 0.16, 3), milliseconds: wave(96, 700, 2900, 5),
        total: { key: "", requests: 671, inputTokens: 3910000, outputTokens: 402000, dollars: 8.42 },
        totalFailed: 4, totalRefused: 12, unpriced: 38,
        models: of([["claude-sonnet-5-6", 402, 3100000, 311000, 7.61], ["fast", 231, 740000, 82000, 0.81], ["chat", 38, 70000, 9000, 0]]),
        profiles: of([["everybody", 440, 3170000, 320000, 7.61], ["children", 231, 740000, 82000, 0.81]]),
        people: of([["ann", 390, 2900000, 290000, 7.02], ["ben", 231, 740000, 82000, 0.81], ["nas", 50, 270000, 30000, 0.59]]),
        budgets: [{ profile: "children", since: ago(3 * day), dollars: 5, dollarsUsed: 3.1, tokensUsed: 2400000 }],
      };
    },
  },
};
