import { useQuery } from "@tanstack/react-query";
import { client, type Config, take, useDraft } from "../api";
import { Feature, turn } from "../feature";
import type { Field } from "../form";
import { domainLists, fileTypes } from "../known";
import { LogLink } from "../logs";
import { making } from "../making";
import { webFilters } from "../policy";
import { live as onFirewall } from "../scope";
import { Cell, Notice, PageHead, Panel, Table, when } from "../ui";
import { appChoices, useApps } from "./apps";
import { addressObjects, names, tagOptions } from "./collections";
import { tenantRestrictions } from "../policy";
import { Section } from "./system";
import { texts } from "../texts/proxy";

const protocols = [
  { value: "http", label: "HTTP proxy (HTTP and HTTPS CONNECT)" },
  { value: "socks", label: "SOCKS 4/5 proxy" },
  { value: "ftp", label: "FTP proxy" },
];
const short: Record<string, string> = { http: "HTTP and HTTPS", socks: "SOCKS", ftp: "FTP" };

/** The applications come from the firewall, so the settings are made when they are known. */
const settingsWith = (apps: Parameters<typeof appChoices>[0], old: boolean): Field[] => [
  { key: "from", label: "Allowed source zones", type: "list", only: true, options: names("zones"), help: texts.from },
  { key: "sources", label: "Allowed source addresses", type: "list", only: true, options: addressObjects, help: texts.sources },
  { key: "protocols", label: "Protocols", type: "list", only: true, options: () => protocols, help: texts.protocols },
  { key: "signIn", label: "Require authentication", type: "check", help: texts.signIn },
  { key: "announce", label: "Auto-configuration (WPAD and PAC)", type: "check", help: texts.announce },
  { key: "blockSites", label: "Blocked domains", type: "list", placeholder: "example.com", options: domainLists, help: texts.blockSites },
  { key: "webFilter", label: "Web filter", type: "choice", none: "None", options: webFilters, help: texts.webFilter },
  { key: "blockApps", label: "Blocked applications", type: "list", only: true, any: "None", options: making((c) => appChoices(apps, c), "apps"), help: texts.blockApps },
  { key: "blockFileTypes", label: "Blocked file types", type: "list", only: true, any: "None", options: fileTypes, help: texts.blockFileTypes },
  // From before there were file types. Nobody has to start with it now.
  ...(old ? [{ key: "blockFiles", label: "Blocked file extensions (typed)", type: "list", placeholder: "exe", help: texts.blockFiles } as Field] : []),
  { key: "ftpReadOnly", label: "FTP read-only", help: texts.ftpReadOnly, type: "check" },
  { key: "httpPort", label: "HTTP proxy port", help: texts.httpPort, type: "number", placeholder: "3128", more: true },
  { key: "socksPort", label: "SOCKS port", help: texts.socksPort, type: "number", placeholder: "1080", more: true },
  { key: "ftpPort", label: "FTP port", help: texts.ftpPort, type: "number", placeholder: "2121", more: true },
  { key: "tag", label: "Traffic tag", options: tagOptions, more: true, help: texts.tag },
  { key: "tenantRestriction", label: "Tenant restriction", type: "choice", none: "None", options: tenantRestrictions, help: texts.tenantRestriction },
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
    has("http") && { what: "Browsers and operating systems", how: `${at}, port ${p.httpPort ?? 3128}`, more: "As the proxy for HTTP and for HTTPS" },
    has("http") && p.announce && { what: "PAC URL", how: `http://${at}:${p.httpPort ?? 3128}/proxy.pac`, more: "Devices that look for a proxy find it with DHCP. Others take this address" },
    has("socks") && { what: "SOCKS clients", how: `${at}, port ${p.socksPort ?? 1080}`, more: "Version 5 if there is a choice, and let the proxy look up names" },
    has("ftp") && { what: "FTP clients", how: `${at}, port ${p.ftpPort ?? 2121}`, more: "With the name user@server, such as anonymous@ftp.example.com" },
  ].filter((r) => !!r);
  return (
    <Panel title="Client configuration" className="mb-4">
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
        <Table head={["Protocol", "Port", "Open connections", "Since service start"]} empty="">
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
      <Panel title="Clients in the last hour" className="mb-4">
        <Table head={["Address", "User", "Open connections", "Since service start", "Last active"]} empty="No device used the proxy yet.">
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
  const apps = useApps().data;
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const on = !!config.proxy?.enabled;
  return (
    <>
      <PageHead title="Proxy" about={texts.proxy} />
      <Feature
        title="Proxy"
        part="proxy"
        value={on ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: texts.off },
          { value: "on", label: "On", about: texts.on },
        ]}
        onChange={(c, v) => choose(c, v === "on")}
      >
        {on && !config.proxy?.from?.length ? (
          <Notice tone="warn">Choose the zones whose devices may use it, in the settings below.</Notice>
        ) : null}
      </Feature>
      {on && <Connect config={config} />}
      {onFirewall && <Live />}
      <Section part={{ key: "proxy", title: "Settings", fields: settingsWith(apps, !!config.proxy?.blockFiles?.length) }} config={config} />
    </>
  );
}
