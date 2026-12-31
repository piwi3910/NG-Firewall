import { RefreshCw } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { client, take, useAction, useDraft, useRights } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import type { Field, Item } from "../form";
import { making } from "../making";
import { bytes, IconButton, Notice, Tag, when } from "../ui";
import { names } from "./collections";
import { Section } from "./system";
import { applications, exceptionFields } from "./webfirewall";
import { certificates, fixedObjects } from "../objects";
import { live as onFirewall } from "../scope";

const nameField: Field = { key: "name", label: "Name", placeholder: "Letters, digits, - and _" };
const descriptionField: Field = { key: "description", label: "Description" };
const nameColumn: Column = {
  head: "Name",
  cell: (i) => (
    <>
      <span className="font-medium">{String(i.name)}</span>
      {i.description ? <p className="text-xs text-soft">{String(i.description)}</p> : null}
    </>
  ),
};
const is = (key: string, ...values: string[]) => (i: Item) => values.includes(String(i[key]));

const web = is("mode", "https", "http");
const chosen = (i: Item, key: string) => web(i) && Boolean(i["protection.mode"] || i[key]);

const modes: Record<string, string> = {
  https: "HTTPS: the firewall handles encryption",
  http: "HTTP: without encryption",
  tls: "TLS: another protocol, the firewall handles encryption",
  "tls-passthrough": "TLS passthrough: the servers handle encryption",
  tcp: "TCP: everything as it is",
};

export function PublishedServices() {
  const live = useQuery({ queryKey: ["published"], queryFn: () => take(client.GET("/status/published")), refetchInterval: 5000, enabled: onFirewall, retry: false });
  return (
    <CollectionPage
      name="publishedServices"
      noun="service"
      title="Published services"
      about="A reverse proxy and load balancer: offers a server inside to the internet or another zone, with encryption and health checks. Needs no policy or port forward."
      empty="Nothing is published yet."
      fresh={() => ({ name: "", from: [], mode: "https", port: 443, redirectHttp: true, servers: [{ name: "server1", address: "", port: 80 }] })}
      columns={[
        nameColumn,
        { head: "From", cell: (i) => <Words of={i.from} /> },
        {
          head: "Answers to",
          cell: (i) => (
            <>
              <Words of={i.hostNames} any="any name" />
              <p className="mt-1 text-xs text-soft">
                {String(i.mode)}, port {String(i.port)}
                {i.path ? `, below ${i.path}` : ""}
              </p>
            </>
          ),
        },
        {
          head: "Servers",
          cell: (i) => {
            const now = live.data?.find((x) => x.name === i.name)?.servers;
            // An address object stands for several servers, so show what runs.
            if (now?.length)
              return (
                <ul className="space-y-1">
                  {now.slice(0, 6).map((s) => (
                    <li key={s.name} className="flex flex-wrap items-center gap-2">
                      <Tag tone={s.state === "up" ? "good" : s.state === "down" ? "bad" : "plain"}>{s.state}</Tag>
                      <span className="font-mono text-xs">{s.address || s.name}</span>
                      {s.check && <span className="text-xs text-bad">{s.check}</span>}
                    </li>
                  ))}
                  {now.length > 6 && <li className="text-soft">and {now.length - 6} more</li>}
                </ul>
              );
            return <Words of={((i.servers as Item[] | undefined) ?? []).map((s) => `${s.address}:${s.port}`)} any="none" />;
          },
        },
        {
          head: "Traffic", live: true,
          cell: (i) => {
            const now = live.data?.find((x) => x.name === i.name);
            if (!now) return <span className="text-soft">—</span>;
            return (
              <span className="whitespace-nowrap tabular-nums">
                {now.totalConnections.toLocaleString()} {web(i) ? "requests" : "connections"}
                <p className="text-xs text-soft">{bytes(now.bytesOut)} sent</p>
              </span>
            );
          },
        },
      ]}
      fields={[
        nameField,
        descriptionField,
        { key: "from", label: "Who may use it", type: "list", only: true, options: names("zones"), help: "Zones, such as the one of the internet" },
        { key: "sources", label: "Only from these addresses", type: "list", only: true, options: names("addresses"), help: "Address objects. Empty means everyone in those zones" },
        { key: "mode", label: "Type", type: "choice", options: () => Object.entries(modes).map(([value, label]) => ({ value, label })) },
        { key: "port", label: "Port", type: "number" },
        { key: "hostNames", label: "Host names", type: "list", placeholder: "www.example.com", help: "Services with different names can share a port. Empty means any name", show: is("mode", "https", "http", "tls-passthrough") },
        { key: "certificate", label: "Certificate", type: "choice", options: certificates, show: is("mode", "https", "tls") },
        { key: "redirectHttp", label: "Send visitors of port 80 to HTTPS", type: "check", show: is("mode", "https") },
        {
          key: "servers",
          label: "Servers",
          type: "items",
          fields: [
            { key: "name", label: "Name" },
            { key: "address", label: "Address", options: names("addresses") },
            { key: "port", label: "Port", type: "number" },
            { key: "weight", label: "Share", type: "number", placeholder: "1" },
            { key: "backup", label: "Backup", type: "check" },
            { key: "disabled", label: "Off", type: "check" },
          ],
          fresh: { name: "", address: "", port: 80 },
          help: "An address, a host name or an address object. A backup is only used when all others are down",
        },
        {
          key: "serverTls",
          label: "Encryption to the servers",
          more: true,
          type: "choice",
          none: "None",
          options: () => [
            { value: "verify", label: "Encrypted, check the certificate" },
            { value: "no-verify", label: "Encrypted, accept any certificate" },
          ],
          show: is("mode", "https", "http", "tls"),
        },
        {
          key: "balance",
          label: "Share the work",
          more: true,
          type: "choice",
          none: "In turn",
          options: () => [
            { value: "least-connections", label: "To the least busy server" },
            { value: "source", label: "The same visitor address to the same server" },
          ],
        },
        { key: "sticky", label: "Keep a visitor on one server with a cookie", more: true, type: "check", show: web },
        { key: "healthPath", label: "Health check", more: true, placeholder: "/health", help: "A path that must answer without an error. Empty only checks if the server accepts connections", show: web },
        { key: "healthSeconds", label: "Check every (seconds)", more: true, type: "number", placeholder: "5" },
        { key: "path", label: "Only below this path", more: true, placeholder: "/shop", help: "Lets several services share a host name", show: web },
        { key: "address", label: "Address of the firewall", more: true, options: fixedObjects, placeholder: "Any", help: "Needed when you have several public addresses" },
        { key: "log", label: "Log requests", more: true, type: "check" },
        {
          key: "protection.mode",
          label: "Look for attacks in requests",
          more: true,
          type: "choice",
          none: "No",
          options: () => [
            { value: "detect", label: "Only write them to the log" },
            { value: "block", label: "Stop them" },
          ],
          help: "Start with the log for some days, and add exceptions for normal requests that show up on the page Web firewall",
          show: web,
        },
        {
          key: "protection.level",
          label: "How suspicious to be",
          more: true,
          type: "number",
          placeholder: "1, up to 4",
          help: "Each step finds more attacks, and also takes more normal requests for one",
          show: (i) => chosen(i, "protection.level"),
        },
        {
          key: "protection.apps",
          label: "Applications that run there",
          more: true,
          type: "list",
          only: true,
          options: () => Object.entries(applications).map(([value, label]) => ({ value, label })),
          help: "Leaves alone what is normal for them",
          show: (i) => chosen(i, "protection.apps"),
        },
        {
          key: "protection.exceptions",
          label: "Exceptions",
          more: true,
          type: "items",
          fields: exceptionFields,
          fresh: { name: "" },
          help: "Normal requests that were taken for an attack. The page Web firewall fills this in for you",
          show: (i) => chosen(i, "protection.exceptions"),
        },
        { key: "disabled", label: "Turn off without deleting", type: "check" },
      ]}
    />
  );
}

const states = { valid: "good", requesting: "plain", waiting: "plain", failed: "bad" } as const;

function Dns() {
  const own = is("provider", "rfc2136");
  return (
    <CollectionPage
      name="dnsAccounts"
      noun="DNS account"
      title="DNS accounts"
      about="Lets the firewall prove that a domain is yours by adding a DNS record."
      empty="No DNS accounts yet. Certificates that use port 80 do not need one."
      fresh={() => ({ name: "", provider: "cloudflare", token: "" })}
      columns={[nameColumn, { head: "Provider", cell: (i) => String(i.provider) }]}
      fields={[
        nameField,
        descriptionField,
        {
          key: "provider",
          label: "Provider",
          type: "choice",
          options: () => [
            { value: "cloudflare", label: "Cloudflare" },
            { value: "digitalocean", label: "DigitalOcean" },
            { value: "duckdns", label: "Duck DNS" },
            { value: "gandi", label: "Gandi" },
            { value: "hetzner", label: "Hetzner" },
            { value: "rfc2136", label: "Your own DNS server (RFC 2136)" },
          ],
        },
        { key: "server", label: "DNS server", options: fixedObjects, placeholder: "192.168.1.5", show: own },
        { key: "keyName", label: "Name of the key", show: own },
        { key: "keyAlgorithm", label: "Algorithm of the key", type: "choice", none: "hmac-sha256", options: () => [{ value: "hmac-sha512" }], show: own },
        { key: "token", label: "API token or secret", type: "password", help: "Give the token no more rights than changing DNS records" },
      ]}
    />
  );
}

export function Certificates() {
  const draft = useDraft();
  const live = useQuery({ queryKey: ["certificates"], queryFn: () => take(client.GET("/certificates")), refetchInterval: 5000, enabled: onFirewall });
  const { operate } = useRights();
  const renew = useAction((name: string) => take(client.POST("/certificates/{name}/renew", { params: { path: { name } } })));
  return (
    <div className="space-y-10">
      <div>
        {renew.error && <Notice tone="bad">{renew.error.message}</Notice>}
        <CollectionPage
          name="certificates"
          noun="certificate"
          title="Certificates"
          about="For published services, this web interface and SSL inspection of your own servers. The firewall requests and renews them by itself, or you bring your own."
          empty="No certificates yet."
          fresh={() => ({ name: "", domains: [], challenge: "http" })}
          columns={[
            nameColumn,
            { head: "Names", cell: (i) => <Words of={i.challenge === "upload" ? live.data?.find((x) => x.name === i.name)?.domains : i.domains} any="in the certificate" /> },
            {
              head: "State", live: true,
              cell: (i) => {
                const s = live.data?.find((x) => x.name === i.name);
                if (!s) return <span className="text-soft">not committed</span>;
                return (
                  <>
                    <Tag tone={states[s.state]}>{s.state}</Tag>
                    {s.error && <p className="mt-1 max-w-md text-xs break-words text-bad">{s.error}</p>}
                    {s.error && s.next && <p className="mt-1 text-xs text-soft">Next try {when(s.next)}</p>}
                  </>
                );
              },
            },
            {
              head: "Valid until", live: true,
              cell: (i) => {
                const s = live.data?.find((x) => x.name === i.name);
                if (!s?.expires || s.selfSigned) return <span className="text-soft">—</span>;
                return (
                  <>
                    {when(s.expires)}
                    <p className="text-xs text-soft">{s.issuer}</p>
                  </>
                );
              },
            },
            {
              head: "Renew", live: true,
              cell: (i) =>
                operate && i.challenge !== "upload" && live.data?.some((x) => x.name === i.name) ? (
                  <IconButton label={`Request ${i.name} again now`} disabled={renew.isPending} onClick={() => renew.mutate(String(i.name))}>
                    <RefreshCw size={16} />
                  </IconButton>
                ) : null,
            },
          ]}
          fields={[
            nameField,
            descriptionField,
            { key: "domains", label: "Domain names", type: "list", show: (i) => i.challenge !== "upload", placeholder: "www.example.com or *.example.com" },
            {
              key: "challenge",
              label: "Where it comes from",
              type: "choice",
              options: () => [
                { value: "http", label: "Requested, proven through port 80 of this firewall" },
                { value: "dns", label: "Requested, proven with a DNS record" },
                { value: "upload", label: "I have one already" },
              ],
              help: "Names with * need a DNS record",
            },
            { key: "chain", label: "Certificate", show: is("challenge", "upload"), placeholder: "-----BEGIN CERTIFICATE-----", help: "Paste the PEM file, with those between it and its authority. It ends up on one line, which is fine" },
            { key: "key", label: "Private key", type: "password", show: is("challenge", "upload"), help: "Paste the PEM file of the key. It must not have a password, and it is stored as a secret" },
            { key: "zone", label: "Zone of the internet", type: "choice", options: names("zones"), show: is("challenge", "http"), help: "The names must point to the address of the firewall there" },
            { key: "dnsAccount", label: "DNS account", type: "choice", options: making((c) => (c.dnsAccounts ?? []).map((x) => ({ value: x.name })), "dnsAccounts"), show: is("challenge", "dns") },
          ]}
        />
      </div>
      {draft.data && (
        <Section
          config={draft.data.config}
          part={{
            key: "acme",
            title: "Certificate authority",
            fields: [
              { key: "acceptTerms", label: "I accept the terms of the authority", type: "check", help: "For Let's Encrypt: letsencrypt.org/repository" },
              { key: "email", label: "Email address", help: "Optional. The authority may write to it about your account" },
              { key: "directory", label: "Address of another authority", placeholder: "Let's Encrypt", help: "The ACME directory of an authority, also one of your own" },
            ],
          }}
        />
      )}
      <Dns />
    </div>
  );
}
