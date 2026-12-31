import { useQuery } from "@tanstack/react-query";
import { Download, RotateCcw } from "lucide-react";
import { Link } from "react-router";
import { client, home, take, useAction, useDraft, useRights } from "../api";
import type { Field } from "../form";
import { scope, live as onFirewall } from "../scope";
import { Button, Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { names } from "./collections";
import { Section } from "./system";

const settings: Field[] = [
  { key: "enabled", label: "Decrypt", type: "check", help: "Also choose it in each policy whose traffic should be opened" },
  {
    key: "onFailure",
    label: "Connections that cannot be decrypted",
    type: "choice",
    none: "Let them pass as they are",
    options: () => [{ value: "deny", label: "Stop them" }],
    help: "Such as those of apps that only accept their own certificate. The first attempt of such an app fails, and then it is left alone for a day",
  },
  { key: "ports", label: "Ports with encrypted connections", type: "list", placeholder: "443", help: "Empty means 443 and 8443" },
];

const exceptions: Field[] = [
  { key: "exceptHosts", label: "Sites", type: "list", placeholder: "example.com", help: "Includes every name below it" },
  { key: "exceptAddresses", label: "Devices and servers", type: "list", only: true, options: names("addresses"), help: "Address objects, as sender or receiver. For devices that cannot install the certificate, such as televisions" },
  {
    key: "decryptAll",
    label: "Also decrypt what is normally left alone",
    type: "check",
    help: "These are services that are known to refuse it, such as those of Apple and WhatsApp, and sites with an extended validation certificate, as many banks have",
  },
];

export function Decryption() {
  const draft = useDraft();
  const { operate } = useRights();
  const live = useQuery({ queryKey: ["decryption"], queryFn: () => take(client.GET("/status/decryption")), refetchInterval: 5000, enabled: onFirewall });
  const forget = useAction(() => take(client.DELETE("/status/decryption/learned")));
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const s = live.data;
  const used = config.policies.some((p) => p.decrypt && !p.disabled);
  const on = config.decryption?.enabled;
  const shared = scope.kind === "shared";
  const count = (n?: number) => (s?.running ? (n ?? 0).toLocaleString() : "—");
  return (
    <>
      <PageHead title="Decryption" about="Opens encrypted connections of the policies you choose, so intrusion prevention can look for attacks in them. Everything else stays private.">
        <Button disabled={!operate || shared || !s?.learned.length || forget.isPending} onClick={() => forget.mutate()}>
          <RotateCcw size={16} /> Try refusals again
        </Button>
      </PageHead>
      <div className="mb-4 space-y-2 empty:hidden">
        {forget.error && <Notice tone="bad">{forget.error.message}</Notice>}
        {on && !used && <Notice tone="warn">No policy decrypts its traffic yet. Edit a policy with intrusion prevention and choose to look into encrypted connections.</Notice>}
        {!on && used && <Notice tone="warn">Policies ask for decryption, but it is switched off. Their traffic is inspected as it is.</Notice>}
        {on && used && !config.ips?.enabled && <Notice tone="warn">Intrusion prevention is switched off, so nothing is decrypted.</Notice>}
      </div>
      {/* A shared configuration decrypts nothing itself, and each firewall has a certificate of its own. */}
      {!shared && (
        <>
      <div className="grid items-start gap-5 xl:grid-cols-2">
        <Panel title="Now">
          <Table head={["State", "Open", "Decrypted", "Passed", "Stopped"]} empty="">
            {[
              <tr key="now">
                <Cell>
                  <Tag tone={s?.running ? "good" : "plain"}>{s?.running ? "running" : "not running"}</Tag>
                </Cell>
                {[s?.connections, s?.decrypted, s?.passed, s?.stopped].map((n, i) => (
                  <Cell key={i} className="tabular-nums">
                    {count(n)}
                  </Cell>
                ))}
              </tr>,
            ]}
          </Table>
        </Panel>
        <Panel title="Certificate for devices">
          <div className="space-y-3 p-5 text-sm">
            {s?.authority ? (
              <>
                <p>
                  Every device whose traffic is decrypted must trust this certificate. Open{" "}
                  {scope.kind === "firewall" ? (
                    <>/certificate at the address of this firewall</>
                  ) : (
                    <Link to="/certificate" className="text-link">
                      {location.origin}/certificate
                    </Link>
                  )}{" "}
                  on the device. That page needs no sign-in, but the device must be in a zone that may use this web interface.
                </p>
                <Authority {...s.authority} />
              </>
            ) : (
              <p className="text-soft">The firewall makes its certificate when you commit the first policy that decrypts.</p>
            )}
          </div>
        </Panel>
      </div>
      <Panel title="Left alone after a refusal" className="mt-6">
        <Table head={["Server", "Device", "Why", "Until"]} empty="Nothing refused to be decrypted.">
          {(s?.learned ?? []).map((l) => (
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
        </>
      )}
      <div className="mt-6 grid items-start gap-5 xl:grid-cols-2">
        <Section part={{ key: "decryption", title: "Settings", fields: settings }} config={config} />
        <Section part={{ key: "decryption", title: "Never decrypt", fields: exceptions }} config={config} look="plain" />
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
      "Debian and Ubuntu: save the file as /usr/local/share/ca-certificates/ng-firewall.crt and run update-ca-certificates as root.",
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
          {sorted.map((s) => (
            <Panel key={s.name} title={s === mine ? `${s.name}, which you seem to use` : s.name}>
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
          ))}
        </div>
      )}
    </main>
  );
}
