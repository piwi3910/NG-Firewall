import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { client, type Config, take, useDraft } from "../api";
import { Feature, turn } from "../feature";
import type { Field } from "../form";
import { LogLink } from "../logs";
import { live as onFirewall } from "../scope";
import { Cell, Notice, PageHead, Panel, Table, when } from "../ui";
import { names, tagOptions } from "./collections";
import { Section } from "./system";

const protocols = [
  { value: "http", label: "HTTP and HTTPS: browsers and most programs" },
  { value: "socks", label: "SOCKS 4 and 5: any program that makes TCP connections" },
  { value: "ftp", label: "FTP: programs that copy files" },
];
const short: Record<string, string> = { http: "HTTP and HTTPS", socks: "SOCKS", ftp: "FTP" };

const settings: Field[] = [
  { key: "from", label: "Zones whose devices may use it", type: "list", only: true, options: names("zones"), help: "Never one where the internet comes in" },
  { key: "sources", label: "Only these addresses", type: "list", only: true, options: names("addresses"), help: "Address objects. Empty means every device in those zones" },
  { key: "protocols", label: "Protocols", type: "list", only: true, options: () => protocols, help: "Empty means all three" },
  { key: "signIn", label: "Ask for a name and password", type: "check", help: "With a user of this firewall. Policies and the log then know the person" },
  { key: "announce", label: "Tell devices where the proxy is", type: "check", help: "With DHCP and a script at /proxy.pac. Only devices that look for a proxy follow it" },
  { key: "blockSites", label: "Sites that nobody gets", type: "list", placeholder: "example.com", help: "Also example.com/games, or */ads/ for a part of all sites. Parts only work without encryption" },
  { key: "blockFiles", label: "Types of files that nobody gets", type: "list", placeholder: "exe", help: "Endings. They work for FTP and for pages without encryption" },
  { key: "ftpReadOnly", label: "Only read files with FTP", type: "check" },
  { key: "httpPort", label: "Port for HTTP and HTTPS", type: "number", placeholder: "3128", more: true },
  { key: "socksPort", label: "Port for SOCKS", type: "number", placeholder: "1080", more: true },
  { key: "ftpPort", label: "Port for FTP", type: "number", placeholder: "2121", more: true },
  { key: "tag", label: "Tag for its connections", options: tagOptions, more: true, help: "Policies can then tell them from direct ones" },
];

/** On, it needs a zone. The first one whose devices ask the firewall for names is a good start. */
function choose(c: Config, on: boolean) {
  turn(c, "proxy", on);
  const inside = c.zones.find((z) => z.access?.includes("dns") && z.interfaces.length > 0);
  if (on && !c.proxy?.from?.length && inside) c.proxy = { ...c.proxy, from: [inside.name] };
}

function Connect({ config }: { config: Config }) {
  const p = config.proxy ?? {};
  const has = (k: "http" | "socks" | "ftp") => !p.protocols?.length || p.protocols.includes(k);
  const at = location.hostname;
  const rows = [
    has("http") && { what: "Browsers and systems", how: `${at}, port ${p.httpPort ?? 3128}`, more: "As the proxy for HTTP and for HTTPS" },
    has("http") && p.announce && { what: "Automatic setup", how: `http://${at}:${p.httpPort ?? 3128}/proxy.pac`, more: "Devices that look for a proxy find it with DHCP. Others take this address" },
    has("socks") && { what: "Programs with SOCKS", how: `${at}, port ${p.socksPort ?? 1080}`, more: "Version 5 if there is a choice, and let the proxy look up names" },
    has("ftp") && { what: "FTP programs", how: `${at}, port ${p.ftpPort ?? 2121}`, more: "With the name user@server, such as anonymous@ftp.example.com" },
  ].filter((r) => !!r);
  return (
    <Panel title="Set up devices" className="mb-4">
      <p className="px-4 py-4 text-sm text-soft">Use the address of this firewall in the network of the device.</p>
      <Table head={["For", "Enter", ""]} empty="">
        {rows.map((r) => (
          <tr key={r.what}>
            <Cell>{r.what}</Cell>
            <Cell className="font-mono whitespace-nowrap">{r.how}</Cell>
            <Cell className="text-soft">{r.more}</Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

function Live() {
  const live = useQuery({ queryKey: ["proxy"], queryFn: () => take(client.GET("/status/proxy")), refetchInterval: 5000, enabled: onFirewall });
  const s = live.data;
  if (live.error) return <Notice tone="bad">{live.error.message}</Notice>;
  if (!s?.active) return null;
  return (
    <>
      {!s.running && (
        <div className="mb-4">
          <Notice tone="bad">The proxy does not answer. Devices that use it have no connection now.</Notice>
        </div>
      )}
      <Panel title="Now" className="mb-4">
        <Table head={["Protocol", "Port", "Open connections", "Since the start"]} empty="">
          {s.protocols.map((p) => (
            <tr key={p.protocol}>
              <Cell>{short[p.protocol]}</Cell>
              <Cell className="tabular-nums">{p.port}</Cell>
              <Cell className="tabular-nums">{p.open.toLocaleString()}</Cell>
              <Cell className="tabular-nums">{p.total.toLocaleString()}</Cell>
            </tr>
          ))}
        </Table>
        <p className="px-4 py-4 text-sm text-soft">
          {s.refused.toLocaleString()} requests refused by the settings below, and {s.failed.toLocaleString()} that a policy refused or a server did not answer. See the <LogLink>log</LogLink>.
        </p>
      </Panel>
      <Panel title="Devices in the last hour" className="mb-4">
        <Table head={["Address", "User", "Open connections", "Since the start", "Last used"]} empty="No device used the proxy yet.">
          {s.clients.map((c) => (
            <tr key={c.address}>
              <Cell className="font-mono">{c.address}</Cell>
              <Cell>{c.user ?? "—"}</Cell>
              <Cell className="tabular-nums">{c.open.toLocaleString()}</Cell>
              <Cell className="tabular-nums">{c.total.toLocaleString()}</Cell>
              <Cell className="whitespace-nowrap">{when(c.seen)}</Cell>
            </tr>
          ))}
        </Table>
      </Panel>
    </>
  );
}

export function ProxyServer() {
  const draft = useDraft();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const on = !!config.proxy?.enabled;
  return (
    <>
      <PageHead title="Proxy" about="For devices inside that go out, also called explicit or forward proxy. To offer servers of your own to others (reverse proxy), use the load balancer. Devices and programs that are set to use it reach websites, FTP servers and anything else through this firewall." />
      <Feature
        title="Proxy"
        part="proxy"
        value={on ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: "Devices connect directly. Nothing runs." },
          { value: "on", label: "On", about: "Devices in the chosen zones can use it for web pages, SOCKS and FTP. Others go on as before." },
        ]}
        onChange={(c, v) => choose(c, v === "on")}
      >
        {on && !config.proxy?.from?.length ? (
          <Notice tone="warn">Choose the zones whose devices may use it, in the settings below.</Notice>
        ) : (
          <p className="text-sm text-soft">
            The same <Link to="/policies">policies</Link> decide as without the proxy, with their <Link to="/web-filters">web filters</Link>, <Link to="/decryption">SSL inspection</Link> and <Link to="/antivirus">malware scanning</Link>. What a device may not reach directly, it does not reach through the proxy either.
          </p>
        )}
      </Feature>
      {on && <Connect config={config} />}
      {onFirewall && <Live />}
      <Section part={{ key: "proxy", title: "Settings", fields: settings }} config={config} />
    </>
  );
}
