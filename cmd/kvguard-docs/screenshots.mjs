// Makes the pictures of the web interface for the documentation:
//   node cmd/kvguard-docs/screenshots.mjs build/kvguardd build/kvguard web/dist [pages of docs/, without .md]
// make docs runs it
//
// It starts the service of the firewall without touching the system. For each
// section of a page in docs/, it types the examples into the draft. Then it takes
// each picture that the section shows. The name of a picture says what is on it:
//   images/gui/PAGE/MENU.png         a page of the web interface, such as policies
//   images/gui/PAGE/MENU.VIEW.png    one of several views of a page, such as reports.websites
//   images/gui/PAGE/MENU+NAME.png    the dialog that adds the entry NAME
//   images/gui/PAGE/MENU=NAME.png    the dialog that changes it. In a name, _ stands for /
//                                     and --WORD at the end tells two pictures of the same apart,
//                                     and --tab-NAME shows that tab of the dialog
//   images/gui/PAGE/MENU!BUTTON.png  the dialog that a button opens
//   images/gui/PAGE/MENU~TITLE.png   one part of a page, by its heading
//   images/gui/PAGE/_WHAT.png        one of the special ones below
// Commands that only the pictures need stand in a comment of the page:
//   <!-- pictures: set zone guest interface eth2; set user ann -->
// and <!-- pictures: without examples --> takes the pictures of a section without its examples.
// So a page that shows something the web interface no longer has does not build.
// The same goes for a page with buttons or inputs next to each other that differ in height.
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { request } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { uneven } from "./even.mjs";
import { cast, inDoc, more, removal, status } from "./example-status.mjs";

// make docs installs it there. CHROME names a browser other than the one of the system.
const { chromium } = createRequire(resolve("build/playwright/x.js"))("playwright-core");
const [daemon, cli, web, ...only] = process.argv.slice(2);
if (only.length !== 1) {
  // Each page of the documentation has a firewall of its own, four at a time.
  const names = only.length ? only : readdirSync("docs").filter((f) => f.endsWith(".md") && readFileSync(`docs/${f}`, "utf8").includes("](images/gui/")).map((f) => f.replace(".md", ""));
  if (!only.length) rmSync("docs/images/gui", { recursive: true, force: true });
  let next = 0;
  let bad = 0;
  await Promise.all(
    [0, 1, 2, 3].map(async (n) => {
      while (next < names.length) {
        const child = spawn(process.execPath, [process.argv[1], daemon, cli, web, names[next++]], { stdio: "inherit", env: { ...process.env, SCREENSHOT_PORT: String(18443 + n) } });
        if (await new Promise((done) => child.on("exit", done))) bad++;
      }
    }),
  );
  process.exit(bad ? 1 : 0);
}
const doc = only[0];
const port = Number(process.env.SCREENSHOT_PORT ?? 18443);
const password = "only for the pictures";
const work = mkdtempSync(join(tmpdir(), "kvguard-docs-"));
const sock = join(work, "run/api.sock");
for (const d of ["state", "run", "log", "root"]) mkdirSync(join(work, d));

const kvguardd = spawn(resolve(daemon), ["-state", `${work}/state`, "-run", `${work}/run`, "-log", `${work}/log`, "-root", `${work}/root`, "-services=false", "-listen", `127.0.0.1:${port}`, "-web", web, "-ports", "eth0,eth1,eth2,eth3,eth4"], { stdio: ["ignore", "pipe", "pipe"] });
process.on("exit", () => {
  kvguardd.kill();
  rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});
let said = "";
kvguardd.stdout.on("data", (b) => (said += b));
kvguardd.stderr.on("data", (b) => (said += b));

/** Asks the API on the local socket, which needs no sign-in. */
const api = (method, path, body) =>
  new Promise((done, fail) => {
    const r = request({ socketPath: sock, method, path: `/api/v1${path}`, headers: { "Content-Type": "application/json" } }, (a) => {
      let text = "";
      a.on("data", (b) => (text += b));
      a.on("end", () => (a.statusCode < 300 ? done(text && JSON.parse(text)) : fail(new Error(`${method} ${path}: ${a.statusCode} ${text}`))));
    });
    r.on("error", fail);
    r.end(body && JSON.stringify(body));
  });

const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");

/** Splits a page of docs/ into sections with their examples and pictures. */
function sections(text) {
  const out = [{ title: "", commands: [], pictures: [] }];
  for (const line of text.split("\n")) {
    const at = out[out.length - 1];
    let m;
    if ((m = /^## (.*)/.exec(line))) out.push({ title: m[1], commands: [], pictures: [] });
    else if ((m = /^\s*fw# ((?:set|delete|move) .*)/.exec(line))) m[1].includes("...") || at.commands.push(m[1]);
    else if ((m = /<!-- pictures: (.*) -->/.exec(line))) m[1] === "without examples" ? (at.commands.push = () => 0) : at.commands.push(...m[1].split("; "));
    else for (const p of line.matchAll(/\(images\/gui\/([^)]+)\.png\)/g)) at.pictures.push(p[1]);
  }
  return out;
}

// These sections are alternatives to what comes before, as in reference_test.go.
const instead = ["Internet with a fixed address", "Change the inside network", "Put it in one network with a cable", "Join a Wi-Fi network", "Both on one card"];

const home = "https://192.168.1.1:4443";
let browser, page, clean;
let calm = true; // hide which entries are not committed yet

async function start() {
  for (let i = 0; !said.includes("ready"); i++) {
    if (i > 100 || kvguardd.exitCode !== null) throw new Error(`the service does not start:\n${said}`);
    await new Promise((r) => setTimeout(r, 100));
  }
  browser = await chromium.launch({
    ...(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: "chrome" }),
    // Some pages show the address that the browser uses.
    args: [`--host-resolver-rules=MAP 192.168.1.1:4443 127.0.0.1:${port}`, "--no-proxy-server"],
  });
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, deviceScaleFactor: 1.5, reducedMotion: "reduce", colorScheme: "light", timezoneId: "UTC", locale: "en-GB" });
  page = await context.newPage();
  page.setDefaultTimeout(8000);
  // Chrome loads its list of authorities after it started, and drops what it was connecting to then.
  await page.goto(`${home}/`).catch((e) => {
    if (!e.message.includes("ERR_CERT_VERIFIER_CHANGED")) throw e;
    return page.goto(`${home}/`);
  });
  await page.getByLabel("Setup code", { exact: true }).waitFor();
}

async function signIn() {
  if (await page.getByLabel("Setup code", { exact: true }).count()) {
    await page.getByLabel("Setup code", { exact: true }).fill(/setup code: (\w+)/.exec(said)[1]);
    await page.getByLabel("New password for admin", { exact: true }).fill(password);
    await page.getByLabel("Confirm password", { exact: true }).fill(password);
    await page.keyboard.press("Enter");
    await page.getByRole("link", { name: "Status", exact: true }).first().waitFor();
  }
  // What a firewall in use would say. Everything else is the real answer.
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname.replace("/api/v1", "");
    if (route.request().method() !== "GET") return route.continue();
    if (path === "/config/draft" && calm) return route.fulfill({ json: { ...(await api("GET", path)), changes: [] } });
    if (path.endsWith("/removal")) return route.fulfill({ json: { ...(await api("GET", path + url.search)), ...removal(path.split("/")[2]) } });
    const example = inDoc[doc]?.[path] ?? status[path] ?? (doc === "dashboards" ? more[path] : undefined);
    if (example) return route.fulfill({ json: typeof example === "function" ? example(url.searchParams) : example });
    return route.continue();
  });
}

const type = (commands) => execFileSync(cli, ["-socket", sock], { input: `configure\n${commands.join("\n")}\n`, stdio: ["pipe", "pipe", "pipe"] });

async function reset() {
  const d = await api("GET", "/config/draft");
  await api("PUT", "/config/draft", { revision: d.revision, config: clean });
}

/** Opens a page and waits until it has its data. */
async function open(menu) {
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto(`${home}/${menu === "overview" ? "" : menu.replace(".", "?view=")}`);
  await page.locator("main h1").first().waitFor();
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(150);
}

/** A picture of the whole page. The menu is on few of them, because it makes the rest small. */
async function whole(file, menu = false) {
  const height = await page.evaluate(() => Math.ceil(document.querySelector("main").getBoundingClientRect().bottom + scrollY));
  await page.setViewportSize({ width: 1280, height: Math.min(Math.max(height, 620), 1500) });
  await page.waitForTimeout(100);
  if (menu) return page.screenshot({ path: file });
  const main = await page.locator("main").boundingBox();
  await page.screenshot({ path: file, clip: { ...main, height: Math.min(main.height, 1500) } });
}

const dialog = () => page.locator("dialog[open]");

async function shoot(box, file) {
  await box.waitFor();
  await page.setViewportSize({ width: 1280, height: 2400 });
  await page.evaluate(() => document.activeElement?.blur());
  // A dialog at the side is as high as the window, so that gets the height of what is in it.
  const end = await box.evaluate((e) => e.matches(".az-drawer") && Math.ceil(e.lastElementChild.lastElementChild.getBoundingClientRect().bottom - e.getBoundingClientRect().top) + 24);
  if (end) await page.setViewportSize({ width: 1280, height: Math.min(Math.max(end, 400), 2400) });
  await page.waitForTimeout(150);
  await box.screenshot({ path: file });
}

const special = {
  /** The first sign-in of a new firewall. */
  async _setup(file) {
    await page.setViewportSize({ width: 900, height: 620 });
    await page.screenshot({ path: file });
  },
  /** The portal for users, which is a page of its own. */
  async _dashboard(file) {
    const apps = [
      { kind: "website", name: "nas", label: "Files", description: "Documents of all teams", link: "https://nas.vpn.example.com/" },
      { kind: "vnc", name: "office-pc", label: "Office PC", description: "The computer next to the printer" },
      { kind: "rdp", name: "reception", label: "Reception", description: "Windows computer at the door" },
      { kind: "ssh", name: "web", label: "web", description: "Web server", files: true },
      { kind: "website", name: "wiki", label: "Wiki", description: "wiki.example.com", link: "https://wiki.example.com/" },
    ];
    await page.route("https://vpn.example.com/**", (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/api/page") return route.fulfill({ json: { title: "Example Company", user: "ann", until: new Date(Date.now() + 9 * 3600e3).toISOString(), apps } });
      return route.fulfill({ path: join(`${web}-portal`, path === "/" ? "index.html" : path) });
    });
    await page.setViewportSize({ width: 1280, height: 620 });
    await page.goto("https://vpn.example.com/");
    await page.getByText("Office PC").waitFor();
    await page.waitForLoadState("networkidle");
    await page.screenshot({ path: file });
  },
  /** Which servers of the SSH bastion that portal has. */
  async _sessions(file) {
    await open("ssl-vpn");
    const list = page.locator("section", { has: page.getByRole("heading", { name: "SSH sessions" }) });
    await list.getByRole("switch", { name: "web is published on the portal" }).waitFor();
    await list.screenshot({ path: file });
  },
  /** An SSH program that wants to sign in there. */
  async _code(file) {
    await page.route("https://vpn.example.com/**", (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/api/page") return route.fulfill({ json: { title: "Example Company", user: "carl@example.com", until: new Date(Date.now() + 9 * 3600e3).toISOString(), apps: [], ssh: true } });
      if (path === "/api/code") return route.fulfill({ json: { user: "carl@example.com", address: "198.51.100.23" } });
      return route.fulfill({ path: join(`${web}-portal`, path === "/" ? "index.html" : path) });
    });
    await page.setViewportSize({ width: 1000, height: 440 });
    await page.goto("https://vpn.example.com/?ssh");
    await page.getByLabel("Code from your SSH program").fill("BKTR-WQZD");
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByRole("button", { name: "Allow" }).waitFor();
    await page.screenshot({ path: file });
  },
  /** The files of a server on that portal. */
  async _files(file) {
    await page.route("https://vpn.example.com/**", (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/api/page") return route.fulfill({ json: { title: "Example Company", user: "ann", until: new Date(Date.now() + 9 * 3600e3).toISOString(), apps: [{ kind: "ssh", name: "web", label: "web", files: true }] } });
      const old = (days) => new Date(Date.now() - days * 24 * 3600e3).toISOString();
      const entries = [
        { name: "html", folder: true, size: 0, changed: old(2) }, { name: "logs", folder: true, size: 0, changed: old(0) },
        { name: "backup.tar.gz", size: 48_210_332, changed: old(1) }, { name: "prices.csv", size: 18_420, changed: old(6) }, { name: "readme.txt", size: 812, changed: old(40) },
      ];
      if (path.startsWith("/api/files/")) return route.fulfill({ json: { path: "/var/www", entries } });
      return route.fulfill({ path: join(`${web}-portal`, path === "/" ? "index.html" : path) });
    });
    await page.routeWebSocket("wss://vpn.example.com/**", (ws) => ws.url().includes("/api/files") && ws.send(JSON.stringify({ key: "k", home: "/var/www" })));
    await page.setViewportSize({ width: 1280, height: 420 });
    await page.goto("https://vpn.example.com/#ssh/web");
    await page.getByRole("button", { name: "Files" }).click();
    await page.getByText("prices.csv").waitFor();
    await page.screenshot({ path: file });
  },
  /** A recording of an SSH session, some seconds after it began. */
  async _player(file) {
    await page.route("**/status/bastion/recordings/*", (route) => route.fulfill({ contentType: "application/x-asciicast", body: cast }));
    await open("bastion");
    await page.getByRole("button", { name: /^Play the recording/ }).first().click();
    await dialog().locator(".xterm-rows").getByText("active (running)").waitFor();
    await dialog().getByRole("button", { name: "Pause" }).click();
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.waitForTimeout(150);
    await dialog().screenshot({ path: file });
  },
  /** Users who wait for approval, and who is connected. */
  async _approvals(file) {
    await open("bastion");
    const box = (title) => page.locator("section", { has: page.getByRole("heading", { name: title }) }).boundingBox();
    const [first, last] = [await box("Pending approvals"), await box("Active sessions")];
    await page.screenshot({ path: file, fullPage: true, clip: { x: first.x, y: first.y, width: first.width, height: last.y + last.height - first.y } });
  },
  /** The dialog that shows what changes before a commit. */
  async _commit(file) {
    calm = false;
    await open("policies");
    await page.getByRole("button", { name: "Review and commit" }).click();
    await dialog().waitFor();
    await page.setViewportSize({ width: 1280, height: 560 });
    await page.waitForTimeout(150);
    await dialog().screenshot({ path: file });
    calm = true;
  },
  /** The assistant over a page, with an example of an answer. */
  async _panel(file) {
    await open("policies");
    await page.getByRole("button", { name: "Assistant", exact: true }).click();
    await page.getByRole("button", { name: /^Why does the guest/ }).click();
    await page.getByText("Proposed fix").waitFor();
    await page.setViewportSize({ width: 1440, height: 860 });
    await page.waitForTimeout(150);
    await page.screenshot({ path: file });
  },
  /** The terminal over a page, with a few commands. */
  async _terminal(file) {
    await open("policies");
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.getByRole("button", { name: "Terminal", exact: true }).click();
    const lines = page.locator(".xterm-rows");
    await lines.getByText("> ").first().waitFor();
    for (const c of ["configure", "set policy guest-web from guest to outside service https action allow", "show | compare"]) {
      await page.keyboard.type(`${c}\n`);
      await page.waitForTimeout(300);
    }
    await lines.getByText("guest-web").nth(1).waitFor();
    await page.screenshot({ path: file });
  },
  /** The dashboard with the diagram of sites. */
  async _network(file) {
    await open("dashboards/network");
    await whole(file, true);
  },
  /** One cell of the list of policies while it changes. */
  async "_in-list"(file) {
    await open("policies");
    await page.getByRole("button", { name: "Change the security profiles and log of guest-web" }).click();
    await dialog().waitFor();
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.waitForTimeout(150);
    await page.screenshot({ path: file });
  },
  /** A new policy with a name made from its settings. */
  async "_suggested-name"(file) {
    await open("policies");
    await page.getByRole("button", { name: "Add policy" }).first().click();
    const name = dialog().locator('[data-field="name"] input');
    const is = async (wanted) => {
      const now = await name.inputValue();
      if (now !== wanted) throw new Error(`the suggested name is ${now}, not ${wanted}`);
    };
    for (const [key, zone] of [["from", "inside"], ["to", "outside"]]) {
      await dialog().locator(`[data-field="${key}"] button`).last().click();
      await page.getByRole("option", { name: zone }).first().click();
    }
    await is("inside-to-outside");
    await name.fill("mine");
    await dialog().getByText("Deny", { exact: true }).click();
    await is("mine");
    await name.fill("");
    await is("");
    await name.blur();
    await is("block-inside-to-outside");
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.waitForTimeout(150);
    await dialog().screenshot({ path: file });
  },
  /** Tabs of the dialog of a load balancer. */
  _health: (file) => balancer("Health checks", file),
  _tls: (file) => balancer("TLS and protocol", file),
  _timeouts: (file) => balancer("Timeouts and retries", file),
  /** The dashboard that the page of its status makes. */
  async _balancer(file) {
    await open("load-balancers");
    await page.getByRole("button", { name: "Add as a dashboard" }).click();
    await page.getByRole("heading", { name: "Backend server status" }).waitFor();
    await page.waitForTimeout(300);
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.waitForTimeout(200);
    await page.screenshot({ path: file, clip: await page.locator("main").boundingBox() });
  },
  /** The list of cards, as it looks on a screen. */
  async "_add-cards"(file) {
    await open("overview");
    await page.getByRole("button", { name: "Add cards" }).click();
    await dialog().waitFor();
    await page.setViewportSize({ width: 1280, height: 720 });
    await page.waitForTimeout(150);
    await page.screenshot({ path: file });
  },
  /** A request of the API with the answer of this firewall. */
  async _sent(file) {
    await open("api-docs");
    await page.getByLabel("Search the API").fill("config/running");
    await page.getByRole("button", { name: /config.running/ }).click();
    await page.getByRole("button", { name: "Send", exact: true }).click();
    await page.getByRole("region", { name: "Answer" }).getByText(/^200( OK)?$/).waitFor(); // the answer itself can have 200 in a UUID
    await whole(file);
  },
  /** The page 802.1X accounts while remote RADIUS servers are the default. */
  async _remote(file) {
    await open("radius");
    await whole(file);
  },
  /** The list of firewalls above the menu. */
  async _firewalls(file) {
    await open("overview");
    await page.getByRole("button", { name: /Choose another$/ }).first().click();
    await page.setViewportSize({ width: 1280, height: 560 });
    await page.waitForTimeout(150);
    await page.screenshot({ path: file, clip: { x: 0, y: 0, width: 760, height: 400 } });
  },
  /** What the log offers to do about a connection. */
  async _block(file) {
    await open("log?kind=connection&event=9");
    await page.getByRole("button", { name: "Block", exact: true }).click();
    await shoot(dialog(), file);
  },
  /** From intrusion prevention to what it found. */
  async "_ips-log"(file) {
    await open("ips");
    await page.getByRole("navigation", { name: /^Settings and log/ }).getByRole("link", { name: "Log" }).click();
    await page.getByRole("link", { name: "Intrusion prevention settings" }).waitFor();
    await page.getByText("Known botnet check-in").first().waitFor();
    await page.setViewportSize({ width: 1440, height: 520 });
    await page.waitForTimeout(150);
    await page.screenshot({ path: file });
  },
  /** What a threat is about, with the buttons to decide. */
  async _threat(file) {
    await open("threat-center");
    await page.getByRole("button", { name: "ET MALWARE Known botnet check-in" }).last().click();
    await shoot(dialog(), file);
  },
  /** What a search for an address in all feeds finds. */
  async _lookup(file) {
    await open("threats");
    await page.getByRole("searchbox", { name: "Indicator" }).fill("198.51.100.23");
    await page.getByRole("button", { name: "Look up" }).click();
    await page.getByText("first download").waitFor();
    await shoot(page.locator("section", { has: page.getByRole("heading", { name: "Indicator lookup" }) }), file);
  },
  /** The question for the key of a source. */
  async _key(file) {
    await open("threat-sources");
    await page.getByRole("switch", { name: "Use Recorded Future" }).click();
    await shoot(dialog(), file);
  },
  /** What the services say, with the menu to choose one. */
  async _services(file) {
    await open("log?kind=service");
    await page.setViewportSize({ width: 1440, height: 620 });
    await page.getByText("ann-phone is connected").waitFor();
    await page.getByText("All services", { exact: true }).first().click();
    await page.getByRole("combobox", { name: "Search" }).fill("network");
    await page.getByText("1,840").waitFor();
    await page.waitForTimeout(150);
    await page.screenshot({ path: file });
  },
  /** Two groups of filters in the log, and the values of one. */
  async _filters(file) {
    await open("log?search=user%3Aben+app%3Ayoutube+or+action%3Adeny%2Creject");
    await page.getByRole("button", { name: "Filter by device", exact: true }).first().click();
    await page.getByText("television").last().waitFor();
    await page.setViewportSize({ width: 1440, height: 620 });
    await page.waitForTimeout(150);
    await page.screenshot({ path: file });
  },
  /** The map with everything on it. */
  async _map(file) {
    await open("map");
    await page.setViewportSize({ width: 1560, height: 900 });
    await page.getByRole("button", { name: /Living room/ }).waitFor();
    await page.waitForTimeout(300);
    await page.locator("section[aria-label=Map]").screenshot({ path: file });
  },
  /** The map while it follows a device. */
  async _follow(file) {
    await open("map");
    await page.getByRole("button", { name: /^television/ }).first().click();
    await page.getByRole("heading", { name: "Active destinations" }).waitFor();
    await page.setViewportSize({ width: 1560, height: 900 });
    await page.waitForTimeout(300);
    await page.screenshot({ path: file, clip: await page.locator("main").boundingBox() });
  },
  /** The dialog that puts a device into an address object. */
  async "_add-to-object"(file) {
    await open("devices");
    await page.getByRole("button", { name: "Add Kitchen speaker to an object" }).click();
    await shoot(dialog(), file);
  },
  /** What can be turned on and off on a linked router. */
  async _interfaces(file) {
    await open("switches");
    await page.getByRole("button", { name: "Interfaces of 5g-router" }).click();
    await dialog().getByText("wwan").waitFor();
    await shoot(dialog(), file);
  },
  /** What does not fit yet in the settings of a controller. */
  async _check(file) {
    const f = (id, title, now, wanted, why, more = {}) => ({ id, side: "controller", title, now, wanted, why, change: true, advised: true, ...more });
    await page.route("**/controllers/home/scan", (route) =>
      route.fulfill({
        json: {
          trusted: true, product: "UniFi Network", version: "10.6.111", devices: 14, equipment: 2,
          findings: [
            f("vlan-30", "VLAN 30 (cameras)", "Not there", "Created", "The switches then carry this network to its devices"),
            f("time", "Time server", "Automatic", "192.168.1.1", "Logs of the switches and of the firewall then have the same time"),
            f("dhcp-guard-0", "Protection against strange DHCP servers in Default", "Any device can act as a DHCP server", "Only 192.168.1.1, this firewall", "Another router at a port can then not hand out addresses", { advised: false }),
            f("firewall-lldp-eth1", "LLDP on port eth1 of this firewall", "Off", "On", "The firewall and the switch then tell each other who they are and at which port, which the map shows", { side: "firewall" }),
          ],
        },
      }),
    );
    await open("switches");
    await page.getByRole("button", { name: "Check configuration" }).first().click();
    await dialog().getByRole("button", { name: /^Change \d/ }).waitFor();
    await shoot(dialog(), file);
  },
  /** The first picture of the website and of README.md. */
  async _front(file) {
    await open("policies");
    await page.setViewportSize({ width: 1440, height: 860 });
    await page.waitForTimeout(150);
    await page.screenshot({ path: file });
  },
  /** Two other ways to add a certificate. */
  _upload: (file) => certificate("Import certificate", file),
  _request: (file) => certificate("Create CSR for an external CA", file),
  /** The dialog that shows what an earlier version changes. */
  async "_go-back"(file) {
    await open("history");
    await page.getByRole("button", { name: "Roll back to this version" }).first().click();
    await dialog().getByText("Configuration diff").waitFor();
    await page.setViewportSize({ width: 1280, height: 620 });
    await page.waitForTimeout(150);
    await dialog().screenshot({ path: file });
  },
  /** The bar that says there is something to commit. */
  async _draft(file) {
    calm = false;
    await open("policies");
    await whole(file, true);
    calm = true;
  },
};

async function balancer(tab, file) {
  await open("server-pools");
  await page.getByRole("button", { name: "Edit shop" }).click();
  await dialog().getByRole("button", { name: tab }).click();
  await shoot(dialog(), file);
}

async function certificate(way, file) {
  await open("certificates");
  await page.getByRole("button", { name: "Add certificate", exact: true }).click();
  await dialog().getByText(way, { exact: true }).click();
  await shoot(dialog(), file);
}

for (const part of ["processor", "sensors", "drives", "ports", "acceleration", "capabilities"])
  special[`_${part}`] = async (file) => {
    await open(`hardware?part=${part}`);
    await whole(file);
  };

async function picture(name, file) {
  const what = name.split("/")[1];
  if (special[what]) return special[what](file);
  const [, menu, sign, rest] = /^([a-z-]+(?:\.[a-z-]+)?)(?:([+=~!])(.*?)(?:--.*)?)?$/.exec(what);
  await open(menu);
  if (!sign) return whole(file, menu === "overview");
  if (sign === "~") {
    const heads = page.locator("main h2");
    for (const [i, t] of (await heads.allInnerTexts()).entries())
      if (slug(t) === rest) {
        const h = heads.nth(i);
        // A list below another one has its heading outside of its frame.
        const card = h.locator("xpath=ancestor::section[1]");
        return (await card.count()) ? shoot(card, file) : below(h, file);
      }
    throw new Error(`the page ${menu} has no part ${rest}, only: ${(await heads.allInnerTexts()).map(slug).join(", ")}`);
  }
  if (sign === "!") {
    const buttons = page.locator("main button");
    const found = await buttons.evaluateAll((all) => all.map((b) => b.getAttribute("aria-label") ?? b.innerText));
    const i = found.findIndex((t) => slug(t) === rest);
    if (i < 0) throw new Error(`the page ${menu} has no button ${rest}, only: ${found.map(slug).join(", ")}`);
    await buttons.nth(i).click();
    return shoot(dialog(), file);
  }
  await page.getByRole("button", { name: `Edit ${rest.replaceAll("_", "/")}`, exact: true }).first().click({ timeout: 5000 });
  await dialog().waitFor();
  const tab = /--tab-(.*)$/.exec(what)?.[1];
  if (tab) await dialog().locator("button[aria-pressed]").filter({ hasText: new RegExp(`^${tab}$`, "i") }).click();
  // The form has every field there is. Leave out those that nothing is entered in.
  await page.evaluate(() => {
    for (const f of document.querySelectorAll("dialog[open] [data-field]")) {
      if (f.querySelector("li")) continue;
      const inputs = [...f.querySelectorAll("input, textarea, [data-value]")];
      if (inputs.length && inputs.every((x) => (x.type === "checkbox" ? !x.checked : !(x.dataset.value ?? x.value)))) f.style.display = "none";
    }
    for (const f of document.querySelectorAll("dialog[open] details:has([data-field])")) {
      const used = [...f.querySelectorAll("[data-field]")].some((x) => x.style.display !== "none");
      if (used) f.open = true;
      else f.style.display = "none";
    }
  });
  if (sign === "+")
    await page.evaluate(() => {
      // Adding an entry looks the same, except for these.
      const d = document.querySelector("dialog[open]");
      const h = d.querySelector("h2");
      h.textContent = h.textContent.replace(/^Edit (.*) \S+$/, "Add $1");
      for (const p of d.querySelectorAll("p")) if (p.textContent.startsWith("A new name also goes")) p.style.display = "none";
      for (const x of d.querySelectorAll("details")) if (x.textContent.startsWith("Used in")) x.style.display = "none";
    });
  await shoot(dialog(), file);
}

/** A heading with the list below it. */
async function below(h, file) {
  await page.setViewportSize({ width: 1280, height: 2400 });
  await page.waitForTimeout(150);
  const a = await h.evaluate((e) => {
    const top = e.parentElement.parentElement;
    const r = top.getBoundingClientRect();
    const s = top.nextElementSibling?.matches("section") ? top.nextElementSibling : top.nextElementSibling?.nextElementSibling;
    return { x: r.left - 16, y: r.top - 16, width: r.width + 32, height: (s ?? top).getBoundingClientRect().bottom - r.top + 32 };
  });
  await page.screenshot({ path: file, clip: a });
}

const failed = [];
let taken = 0;
try {
  await start();
  const dir = `docs/images/gui/${doc}`;
  mkdirSync(dir, { recursive: true });
  const all = sections(readFileSync(`docs/${doc}.md`, "utf8"));
  if (doc === "install") await special._setup(`${dir}/_setup.png`);
  await signIn();
  clean = (await api("GET", "/config/draft")).config;
  let usual = [];
  const done = new Set(["install/_setup"]);
  for (const s of all) {
    const commands = instead.includes(s.title) ? s.commands : (usual = [...usual, ...s.commands]);
    if (!s.pictures.length) continue;
    try {
      await reset();
      if (commands.length) type(commands);
      const { problems } = await api("GET", "/config/draft");
      if (problems.length) throw new Error(`the examples have problems: ${JSON.stringify(problems)}`);
    } catch (e) {
      failed.push(`${doc}, ${s.title}: ${e.stderr ?? ""} ${e.message}`);
      continue;
    }
    for (const p of s.pictures) {
      if (p === "install/_setup") continue;
      try {
        if (done.has(p)) throw new Error("this name is used twice");
        if (!p.startsWith(`${doc}/`)) throw new Error("its directory must have the name of the page");
        done.add(p);
        await picture(p, `docs/images/gui/${p}.png`);
        taken++;
        const rows = await page.evaluate(uneven);
        if (rows.length) throw new Error(`controls next to each other have different heights: ${rows.slice(0, 3).join("; ")}`);
      } catch (e) {
        failed.push(`${doc}: ${p}: ${e.message.split("\n")[0]}`);
      }
    }
  }
} finally {
  await browser?.close();
  // It still writes while it stops, and then its directory can't be removed.
  if (kvguardd.exitCode === null) {
    const over = new Promise((done) => kvguardd.on("exit", done));
    kvguardd.kill();
    await over;
  }
}
console.log(`${doc}: ${taken} pictures`);
if (failed.length) {
  console.error(failed.join("\n"));
  process.exit(1);
}
