import { useQuery } from "@tanstack/react-query";
import { BadgeCheck, Check as Tick, Download, RotateCcw } from "lucide-react";
import { Fragment, type ReactNode, useState } from "react";
import { Link } from "react-router";
import { renderSVG } from "uqr";
import { client, type Config, home, take, useAction, useDraft, useRights } from "../api";
import { Feature, type Mode, passing, PolicyModes, turn } from "../feature";
import type { Field } from "../form";
import { making } from "../making";
import { scope, live as onFirewall } from "../scope";
import { Button, Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { names } from "./collections";
import { Section } from "./system";

const settings: Field[] = [
  {
    key: "onFailure",
    label: "Connections that cannot be opened or checked",
    type: "choice",
    none: "Let them pass as they are",
    options: () => [{ value: "deny", label: "Stop them" }],
    help: "Such as those of apps that only accept their own certificate. The first attempt of such an app fails, and then it is left alone for a day",
  },
  { key: "ports", label: "Ports with encrypted connections", type: "list", placeholder: "443", help: "Empty means 443 and 8443" },
];

const authority: Field = {
  key: "authority",
  label: "Authority that signs for opened connections",
  type: "choice",
  none: "One that the firewall makes",
  options: making((c: Config) => (c.authorities ?? []).filter((a) => a.type === "own").map((a) => ({ value: a.name })), { kind: "authorities", with: { type: "own" } }),
  help: "Such as one of your company that your devices trust already. After a change, devices need the new certificate",
};

const exceptions: Field[] = [
  { key: "exceptHosts", label: "Sites", type: "list", placeholder: "example.com", help: "Includes every name below it" },
  { key: "exceptAddresses", label: "Devices and servers", type: "list", only: true, options: names("addresses"), help: "Address objects, as sender or receiver. For devices that cannot install the certificate, such as televisions" },
  {
    key: "decryptAll",
    label: "Also open what is normally left alone",
    type: "check",
    help: "These are services that are known to refuse it, such as those of Apple and WhatsApp, and sites with an extended validation certificate, as many banks have",
  },
];

type Way = "off" | "check" | "open";
type Policy = Config["policies"][number];

const modes: Mode<Way>[] = [
  { value: "off", label: "Off", about: "Encrypted connections pass closed. The firewall sees only where they go." },
  { value: "check", label: "Check certificates only", advised: true, about: "Nothing is opened, and devices need nothing. Stops connections to sites whose certificate is fake, expired or for another name." },
  { value: "open", label: "Open connections", about: "Full SSL interception: intrusion prevention and malware scanning read what is inside. Every device must first trust the certificate of this firewall." },
];

/** Zones with a way to the internet. */
function internet(c: Config) {
  const gateways = c.routes.filter((r) => r.destination === "0.0.0.0/0" || r.destination === "::/0");
  const line = new Set(c.interfaces.filter((i) => i.mode === "dhcp" || i.type === "pppoe" || i.type === "mobile" || gateways.some((r) => r.interface === i.name || (r.gateway && i.addresses?.some((a) => near(a, r.gateway!))))).map((i) => i.name));
  return new Set(c.zones.filter((z) => z.interfaces.some((i) => line.has(i))).map((z) => z.name));
}

/** Whether an IPv4 address is in the network of an interface. */
function near(network: string, address: string) {
  const [own, length] = network.split("/");
  const bits = (a: string) => a.split(".").reduce((n, x) => n * 256 + Number(x), 0);
  const size = 2 ** (32 - Number(length));
  return !network.includes(":") && !address.includes(":") && Math.floor(bits(own!) / size) === Math.floor(bits(address) / size);
}

/** How the standard for the zones of a policy looks for attacks, if it does. */
const standardIps = (c: Config, p: Policy) => {
  const mode = c.standards?.find((s) => !s.disabled && s.ips && (!s.from || s.from === p.from) && s.to === p.to)?.ips;
  return mode === "off" ? undefined : mode;
};

function set(c: Config, p: Policy, way: "none" | "check" | "open" | "own-servers") {
  if (way === "none") delete p.tls;
  else p.tls = way;
  // Without this, nothing reads what is opened.
  if ((way === "open" || way === "own-servers") && (!p.ips || p.ips === "off") && !(way === "open" && p.antivirus)) p.ips = standardIps(c, p) ?? "detect";
}

/** Policies to the internet follow the choice. Guests cannot be asked to install a certificate, so theirs stay closed. */
function choose(c: Config, way: Way) {
  turn(c, "decryption", way !== "off");
  if (way === "off") return;
  const out = internet(c);
  const guests = new Set(c.guestAccess?.zones ?? []);
  const all = passing(c).filter((p) => out.has(p.to) && !out.has(p.from));
  const chosen = all.filter((p) => p.tls === "check" || p.tls === "open");
  for (const p of chosen.length ? chosen : all.filter((p) => !p.disabled)) set(c, p, way === "open" && guests.has(p.from) ? "check" : way);
}

function Step({ number, done, title, children }: { number: number; done?: boolean; title: string; children: ReactNode }) {
  return (
    <li className="flex gap-4 px-5 py-4">
      <span aria-hidden className={`flex size-7 shrink-0 items-center justify-center rounded-full border text-sm font-medium ${done ? "border-accent text-accent" : "border-line text-soft"}`}>
        {done ? <Tick size={16} /> : number}
      </span>
      <div className="min-w-0 flex-1 space-y-2 text-sm">
        <h3 className="font-medium text-ink">
          {title} {done && <span className="sr-only">(done)</span>}
        </h3>
        {children}
      </div>
    </li>
  );
}

const files = [
  { file: "crt", label: "Windows, Mac, Android" },
  { file: "mobileconfig", label: "iPhone, iPad" },
  { file: "pem", label: "Linux, Firefox" },
] as const;

export function Decryption() {
  const draft = useDraft();
  const { operate } = useRights();
  const live = useQuery({ queryKey: ["decryption"], queryFn: () => take(client.GET("/status/decryption")), refetchInterval: 5000, enabled: onFirewall });
  const forget = useAction(() => take(client.DELETE("/status/decryption/learned")));
  const make = useAction(() => take(client.POST("/decryption/authority")));
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const s = live.data;
  const shared = scope.kind === "shared";
  const used = passing(config).filter((p) => (p.tls || p.ai || p.companyAccounts) && !p.disabled);
  const opens = used.filter((p) => p.tls === "open");
  const servers = used.some((p) => p.tls === "own-servers");
  const on = !!config.decryption?.enabled;
  const way: Way = !on ? "off" : opens.length ? "open" : "check";
  const inspects = !!config.ips?.enabled || !!config.antivirus?.enabled;
  const count = (n?: number) => (s?.running ? (n ?? 0).toLocaleString() : "—");
  const page = scope.kind === "firewall" ? "https://<that firewall>/certificate" : `${location.origin}/certificate`;
  return (
    <>
      <PageHead
        title="SSL inspection"
        about="Also called SSL interception, TLS decryption or HTTPS inspection. Most traffic is encrypted, so the firewall cannot see attacks in it. Here you choose how closely it looks."
      />
      <div className="mb-4 space-y-2 empty:hidden">
        {forget.error && <Notice tone="bad">{forget.error.message}</Notice>}
        {make.error && <Notice tone="bad">{make.error.message}</Notice>}
      </div>
      <Feature title="How closely to look" part="decryption" choice="tls" value={way} modes={modes} onChange={choose}>
        {way === "off" ? (
          <p className="text-sm text-soft">You can make the certificate below and install it on your devices first. Nothing changes for them until you choose to open connections.</p>
        ) : used.length === 0 ? (
          <Notice tone="warn">Nothing is checked or opened yet. Choose the policies below.</Notice>
        ) : way === "open" && !s?.authority && !shared ? (
          <Notice tone="warn">Make the certificate and install it on your devices before you commit. Without it, browsers show a warning for every site.</Notice>
        ) : null}
        {on && !inspects && (opens.length > 0 || servers) && (
          <Notice tone="warn">
            <p>Nothing is opened while <Link to="/ips">intrusion prevention</Link> and <Link to="/antivirus">malware scanning</Link> are off, because nothing else reads what is inside.</p>
          </Notice>
        )}
      </Feature>
      {!shared && (
        <Panel title="To open connections: what you need to do" className="mb-6">
          <p className="border-b border-line px-5 py-3 text-sm text-soft">
            The firewall steps in between: it answers your device in place of the site, reads what passes, and makes its own encrypted connection to the site. Your device sees a certificate made by this firewall instead of the one of the site, so it must trust this firewall. Checking certificates needs none of this.
          </p>
          <ol className="divide-y divide-line">
            <Step number={1} done={!!s?.authority} title="Make the certificate of this firewall">
              {s?.authority ? (
                <>
                  <p>
                    {s.authority.name}, valid until {when(s.authority.expires)}
                  </p>
                  <p className="font-mono text-xs break-all text-soft">SHA-256 {s.authority.fingerprint}</p>
                </>
              ) : (
                <>
                  <p>It is made once and stays the same. The private key never leaves the firewall.</p>
                  <Button look="main" disabled={!operate || make.isPending || !live.data} onClick={() => make.mutate()}>
                    <BadgeCheck size={16} /> Make the certificate
                  </Button>
                </>
              )}
            </Step>
            <Step number={2} title="Install it on every device whose traffic is opened">
              <p>
                Open{" "}
                {scope.kind === "firewall" ? (
                  page
                ) : (
                  <Link to="/certificate" className="break-all text-link">
                    {page}
                  </Link>
                )}{" "}
                on the device. It shows the steps for that device and checks at the end whether it worked. No sign-in is needed, but the zone of the device must be allowed to open this web interface.
              </p>
              {s?.authority && scope.kind !== "firewall" && (
                <details>
                  <summary className="cursor-pointer text-link">For a phone or tablet: scan the address</summary>
                  <img alt={`QR code for ${page}`} className="mt-2 w-40 rounded-md" src={`data:image/svg+xml,${encodeURIComponent(renderSVG(page, { border: 2 }))}`} />
                </details>
              )}
              {s?.authority && scope.kind !== "firewall" && (
                <p className="flex flex-wrap gap-2">
                  {files.map((f) => (
                    <a key={f.file} href={`/api/v1/decryption/authority/${f.file}`} className="az-btn az-btn--secondary hover:no-underline">
                      <Download size={16} aria-hidden /> {f.label}
                    </a>
                  ))}
                </p>
              )}
            </Step>
            <Step number={3} done={inspects} title="Turn on intrusion prevention or malware scanning">
              <p>
                They read what is opened. {inspects ? "At least one is on." : <><Link to="/ips">Intrusion prevention</Link> looks for attacks, <Link to="/antivirus">malware scanning</Link> looks into downloads.</>}
              </p>
            </Step>
            <Step number={4} done={on && opens.length > 0} title="Choose Open connections above, and commit">
              <p>Try it with one device first: add a policy with only that device as the source, before the others, and open just that one.</p>
            </Step>
          </ol>
        </Panel>
      )}
      {way !== "off" && (
        <PolicyModes
          title="Traffic to look at"
          about="Each policy has its own choice, so different ways can be used at once. It is the same setting as in the policy itself."
          value={(p) => p.tls ?? "none"}
          modes={[
            { value: "none", label: "Leave closed" },
            { value: "check", label: "Check" },
            { value: "open", label: "Open" },
            { value: "own-servers", label: "Own servers" },
          ]}
          onChange={(p, v, c) => set(c, p, v)}
        />
      )}
      <Panel title="Connections to your own servers" className="mb-6">
        <div className="space-y-3 p-5 text-sm">
          <p>Visitors from the internet cannot be asked to install a certificate, and need not: the firewall uses the certificate of your server itself.</p>
          <ul className="list-disc space-y-1.5 pl-5">
            <li>
              For websites, let the policy send visitors to a <Link to="/server-pools">load balancer</Link>. The firewall then also inspects the requests with its web application firewall.
            </li>
            <li>
              For servers behind a port forward, add their certificate and key under <Link to="/certificates">Certificates</Link>, and choose Own servers above for the policy that lets visitors in.
            </li>
          </ul>
        </div>
      </Panel>
      {/* A shared configuration opens nothing itself. */}
      {!shared && (
        <>
          <Panel title="Now">
            <Table head={["State", "Connections", "Opened", "Checked", "Left closed", "Stopped"]} empty="">
              {[
                <tr key="now">
                  <Cell>
                    <Tag tone={s?.running ? "good" : "plain"}>{s?.running ? "running" : "not running"}</Tag>
                  </Cell>
                  {[s?.connections, s?.decrypted, s?.checked, s?.passed, s?.stopped].map((n, i) => (
                    <Cell key={i} className="tabular-nums">
                      {count(n)}
                    </Cell>
                  ))}
                </tr>,
              ]}
            </Table>
          </Panel>
          {!!s?.learned.length && (
            <Panel title="Left alone after a refusal" className="mt-6">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3 text-sm text-soft">
                These did not accept to be opened, so they stay closed for a day.
                <Button disabled={!operate || forget.isPending} onClick={() => forget.mutate()}>
                  <RotateCcw size={16} /> Try them again
                </Button>
              </div>
              <Table head={["Server", "Device", "Why", "Until"]} empty="">
                {s.learned.map((l) => (
                  <tr key={`${l.source} ${l.address} ${l.host}`}>
                    <Cell className="font-mono text-xs break-all">
                      {l.host}
                      {l.address && l.address !== l.host && ` at ${l.address}`}
                    </Cell>
                    <Cell className="font-mono text-xs">{l.source ?? "all"}</Cell>
                    <Cell>{l.reason}</Cell>
                    <Cell className="whitespace-nowrap">{when(l.until)}</Cell>
                  </tr>
                ))}
              </Table>
            </Panel>
          )}
        </>
      )}
      <div className="mt-6 grid items-start gap-5 xl:grid-cols-2">
        <Section part={{ key: "decryption", title: "Never open or check", fields: exceptions }} config={config} />
        <Section part={{ key: "decryption", title: "Settings", fields: [authority, ...settings] }} config={config} look="plain" />
      </div>
    </>
  );
}

function Authority({ name, fingerprint, expires }: { name: string; fingerprint: string; expires: string }) {
  return (
    <dl className="space-y-2 text-sm">
      <div>
        <dt className="text-soft">Name</dt>
        <dd>{name}</dd>
      </div>
      <div>
        <dt className="text-soft">SHA-256 fingerprint</dt>
        <dd className="font-mono text-xs break-all">{fingerprint}</dd>
      </div>
      <div>
        <dt className="text-soft">Valid until</dt>
        <dd>{when(expires)}</dd>
      </div>
    </dl>
  );
}

const systems: { name: string; file: "crt" | "pem" | "mobileconfig"; steps: string[]; is: RegExp }[] = [
  {
    name: "iPhone and iPad",
    file: "mobileconfig",
    is: /iPhone|iPad/,
    steps: [
      "Download the profile in Safari and allow it.",
      "Open Settings, tap Profile Downloaded and install it.",
      "Go to General, About, Certificate Trust Settings and switch on the certificate of this firewall. Without this step it does nothing.",
    ],
  },
  {
    name: "Android",
    file: "crt",
    is: /Android/,
    steps: [
      "Download the certificate.",
      "Open Settings and search for CA certificate. It is usually below Security, Encryption and credentials, Install a certificate.",
      "Choose CA certificate, confirm the warning and pick the downloaded file.",
      "Browsers use it from now on. Most other apps on Android do not, so their connections are left alone.",
    ],
  },
  {
    name: "Windows",
    file: "crt",
    is: /Windows/,
    steps: [
      "Download the certificate and open it.",
      "Choose Install Certificate, then Local Machine.",
      "Place it in the store Trusted Root Certification Authorities.",
    ],
  },
  {
    name: "Mac",
    file: "crt",
    is: /Macintosh/,
    steps: ["Download the certificate and open it. Keychain Access adds it to a keychain.", "Double-click it there, open Trust and choose Always Trust."],
  },
  {
    name: "Linux",
    file: "pem",
    is: /Linux|CrOS/,
    steps: [
      "Debian and Ubuntu: save the file as /usr/local/share/ca-certificates/kuvryn-guard.crt and run update-ca-certificates as root.",
      "Fedora: save it in /etc/pki/ca-trust/source/anchors and run update-ca-trust as root.",
      "Chrome has a list of its own: open chrome://certificate-manager and import it there.",
    ],
  },
  {
    name: "Firefox",
    file: "pem",
    is: /Firefox/,
    steps: ["On Windows, Mac and Android, Firefox can use the certificates of the system.", "Otherwise open Settings, search for certificates, choose View Certificates, Authorities, Import, and trust it for websites."],
  },
];

/** The port where the firewall shows a certificate of its authority. */
const trustPort = 28012;

/** Tries whether this browser trusts the certificate, by loading something that needs it. */
function TrustCheck() {
  const [state, setState] = useState<"" | "trying" | "yes" | "no">("");
  const attempt = async () => {
    setState("trying");
    try {
      await fetch(`https://${location.hostname}:${trustPort}/`, { cache: "no-store", signal: AbortSignal.timeout(8000) });
      setState("yes");
    } catch {
      setState("no");
    }
  };
  return (
    <Panel title="Check whether it worked">
      <div className="space-y-3 p-5 text-sm">
        <p>This tries a connection that only works in a browser that trusts the certificate.</p>
        <Button look="main" disabled={state === "trying"} onClick={() => void attempt()}>
          <BadgeCheck size={16} /> Check this device
        </Button>
        <div>
          {state === "yes" && <Notice tone="good">This browser trusts the certificate. The device is ready.</Notice>}
          {state === "no" && <Notice tone="warn">This browser does not trust the certificate yet, or cannot reach port {trustPort} of the firewall. Go through the steps again, then close the browser completely and open it again.</Notice>}
        </div>
      </div>
    </Panel>
  );
}

/** Helps people on the network to trust the firewall. Needs no sign-in. */
export function InstallCertificate() {
  const authority = useQuery({ queryKey: ["authority"], queryFn: () => take(home.GET("/decryption/authority")), retry: 1 });
  // An iPad says that it is a Mac, but only one of them can be touched.
  const touchMac = /Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1;
  const mine = systems.find((s) => (touchMac ? s.name.startsWith("iPhone") : s.is.test(navigator.userAgent)));
  const sorted = mine ? [mine, ...systems.filter((s) => s !== mine)] : systems;
  return (
    <main className="mx-auto max-w-3xl p-5 md:p-9">
      <PageHead title="Certificate of this network" about="The firewall of this network looks for attacks in encrypted connections. For that, your device has to trust its certificate." />
      {authority.error && <Notice tone="warn">{authority.error.message}</Notice>}
      {authority.data && (
        <div className="space-y-5">
          <Notice tone="warn">With this certificate, the firewall can read what your device sends to most sites. Only install it if you trust who runs this network, and compare the fingerprint with them.</Notice>
          <Panel title="This certificate">
            <div className="p-5">
              <Authority {...authority.data} />
            </div>
          </Panel>
          {sorted.map((s, i) => (
            <Fragment key={s.name}>
              <Panel title={s === mine ? `${s.name}, which you seem to use` : s.name}>
                <div className="space-y-4 p-5 text-sm">
                  <a href={`/api/v1/decryption/authority/${s.file}`} className={`az-btn hover:no-underline ${s === mine ? "az-btn--primary" : "az-btn--secondary"}`}>
                    <Download size={16} aria-hidden /> Download for {s.name}
                  </a>
                  <ol className="list-decimal space-y-1.5 pl-5">
                    {s.steps.map((x) => (
                      <li key={x}>{x}</li>
                    ))}
                  </ol>
                </div>
              </Panel>
              {i === 0 && <TrustCheck />}
            </Fragment>
          ))}
        </div>
      )}
    </main>
  );
}
