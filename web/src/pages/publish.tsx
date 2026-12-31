import { RefreshCw } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { type Config, client, take, useAction, useDraft, useRights } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import type { Field, Item } from "../form";
import { making } from "../making";
import { bytes, IconButton, Notice, Tag, when } from "../ui";
import { names } from "./collections";
import { Section } from "./system";
import { openAt } from "../policy";
import { fixedObjects } from "../objects";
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

/** Which policies send traffic to a pool, also those in rule sets. */
const usersOf = (c: Config, pool: unknown) => [
  ...c.policies.filter((p) => p.sendTo?.pool === pool).map((p) => ({ name: p.name, to: openAt("/policies", "policies", p.name) })),
  ...(c.ruleSets ?? []).flatMap((s) => s.policies.filter((p) => p.sendTo?.pool === pool).map((p) => ({ name: `${s.name}: ${p.name}`, to: openAt("/rule-sets", "ruleSets", s.name) }))),
];

export function ServerPools() {
  const live = useQuery({ queryKey: ["published"], queryFn: () => take(client.GET("/status/published")), refetchInterval: 5000, enabled: onFirewall, retry: false });
  return (
    <CollectionPage
      name="serverPools"
      noun="server pool"
      title="Server pools"
      about="Servers inside that share the work. A policy sends traffic to a pool (reverse proxy and load balancer), and the firewall checks which servers work."
      empty="No server pools yet. Add one here, or while you add a policy."
      fresh={() => ({ name: "", servers: [{ name: "server1", address: "", port: 80 }] })}
      columns={[
        nameColumn,
        {
          head: "Servers",
          cell: (i, c) => {
            const uses = c.policies.filter((p) => p.sendTo?.pool === i.name).map((p) => p.name);
            // An address object stands for several servers, so show what runs.
            const now = live.data?.find((x) => uses.includes(x.name))?.servers;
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
          head: "Used by",
          cell: (i, c) => {
            const uses = usersOf(c, i.name);
            if (!uses.length) return <span className="text-soft">no policy yet</span>;
            return (
              <span className="flex flex-wrap gap-x-3">
                {uses.map((u) => (
                  <Link key={u.to + u.name} className="text-link" to={u.to}>
                    {u.name}
                  </Link>
                ))}
              </span>
            );
          },
        },
        {
          head: "Traffic", live: true,
          cell: (i, c) => {
            const uses = c.policies.filter((p) => p.sendTo?.pool === i.name).map((p) => p.name);
            const now = (live.data ?? []).filter((x) => uses.includes(x.name));
            if (!now.length) return <span className="text-soft">—</span>;
            return (
              <span className="whitespace-nowrap tabular-nums">
                {now.reduce((n, x) => n + x.totalConnections, 0).toLocaleString()} connections or requests
                <p className="text-xs text-soft">{bytes(now.reduce((n, x) => n + x.bytesOut, 0))} sent</p>
              </span>
            );
          },
        },
      ]}
      fields={[
        nameField,
        descriptionField,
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
          key: "balance",
          label: "Share the work",
          type: "choice",
          none: "In turn",
          options: () => [
            { value: "least-connections", label: "To the least busy server" },
            { value: "source", label: "The same visitor address to the same server" },
          ],
        },
        {
          key: "serverTls",
          label: "Encryption to the servers",
          type: "choice",
          none: "None",
          options: () => [
            { value: "verify", label: "Encrypted, check the certificate" },
            { value: "no-verify", label: "Encrypted, accept any certificate" },
          ],
        },
        { key: "healthPath", label: "Health check", placeholder: "/health", help: "For websites: a path that must answer without an error. Empty only checks if the server accepts connections" },
        { key: "healthSeconds", label: "Check every (seconds)", type: "number", placeholder: "5" },
        { key: "sticky", label: "Keep a visitor on one server with a cookie", type: "check", help: "For websites" },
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
          about="For websites that policies send to servers, and for this web interface. The firewall requests and renews them by itself."
          empty="No certificates yet."
          fresh={() => ({ name: "", domains: [], challenge: "http" })}
          columns={[
            nameColumn,
            { head: "Names", cell: (i) => <Words of={i.domains} /> },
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
                operate && live.data?.some((x) => x.name === i.name) ? (
                  <IconButton label={`Request ${i.name} again now`} disabled={renew.isPending} onClick={() => renew.mutate(String(i.name))}>
                    <RefreshCw size={16} />
                  </IconButton>
                ) : null,
            },
          ]}
          fields={[
            nameField,
            descriptionField,
            { key: "domains", label: "Domain names", type: "list", placeholder: "www.example.com or *.example.com" },
            {
              key: "challenge",
              label: "Prove that the names are yours",
              type: "choice",
              options: () => [
                { value: "http", label: "Through port 80 of this firewall" },
                { value: "dns", label: "With a DNS record" },
              ],
              help: "Names with * need a DNS record",
            },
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
