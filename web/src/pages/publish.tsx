import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { type Config, client, take } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import type { Field, Item } from "../form";
import { bytes, Tag } from "../ui";
import { certificates } from "../objects";
import { names } from "./collections";
import { openAt, sentTo } from "../policy";
import { live as onFirewall } from "../scope";

export const nameField: Field = { key: "name", label: "Name", placeholder: "Letters, digits, - and _" };
export const descriptionField: Field = { key: "description", label: "Description" };
export const nameColumn: Column = {
  head: "Name",
  cell: (i) => (
    <>
      <span className="font-medium">{String(i.name)}</span>
      {i.description ? <p className="text-xs text-soft">{String(i.description)}</p> : null}
    </>
  ),
};
export const is = (key: string, ...values: string[]) => (i: Item) => values.includes(String(i[key]));

/** Which policies and reverse proxies send traffic to a pool, also policies in rule sets. */
const usersOf = (c: Config, pool: unknown) => [
  ...(c.reverseProxies ?? []).filter((r) => r.pool === pool).map((r) => ({ name: r.name, to: openAt("/reverse-proxy", "reverseProxies", r.name) })),
  ...c.policies.filter((p) => p.sendTo?.pool === pool).map((p) => ({ name: p.name, to: openAt("/policies", "policies", p.name) })),
  ...(c.ruleSets ?? []).flatMap((s) => s.policies.filter((p) => p.sendTo?.pool === pool).map((p) => ({ name: `${s.name}: ${p.name}`, to: openAt("/rule-sets", "ruleSets", s.name) }))),
];

const some = (o: Record<string, string>) => () => Object.entries(o).map(([value, label]) => ({ value, label }));
/** The address of a server is a host name, which can stand for several. */
const named = (i: Item) => /[a-z]/i.test(String(i.address ?? "")) && /^[^:]*\.[^:]*$/.test(String(i.address));
const isHttp = is("healthType", "http");
const encrypted = is("serverTls", "verify", "no-verify");
const seconds = (key: string, label: string, placeholder: string, help?: string, more?: Partial<Field>): Field => ({ key, label: `${label} (seconds)`, type: "number", placeholder, help, ...more });

/** The form of a load balancer. Its tabs keep it on one screen. */
const poolFields: Field[] = [
  nameField,
  descriptionField,
  ...[
    {
      key: "servers", label: "Servers", type: "items" as const, fresh: { name: "", address: "", port: 80 }, entry: "server",
      fields: [
        { key: "name", label: "Name" },
        { key: "address", label: "Address", options: names("addresses") },
        { key: "port", label: "Port", type: "number" },
        { key: "weight", label: "Weight", type: "number", placeholder: "1" },
        { key: "maxConnections", label: "Max connections", type: "number", placeholder: "No limit" },
        { key: "state", label: "State", type: "choice", none: "On", options: some({ drain: "Drain", off: "Off" }) },
        { key: "instances", label: "DNS instances", type: "number", placeholder: "1", show: named },
        { key: "backup", label: "Backup", type: "check" },
      ] satisfies Field[],
      help: "An IP address, a host name or an address object. A host name can stand for several servers, see DNS instances",
    },
    {
      key: "balance", label: "Algorithm", type: "choice" as const, none: "Round robin",
      options: some({ "least-connections": "Least connections", source: "Source IP hash", random: "Random (power of two)", first: "First available", path: "URI hash", parameter: "URL parameter hash", header: "Header hash" }),
    },
    { key: "balanceBy", label: "Parameter or header name", placeholder: "user", show: is("balance", "parameter", "header") },
    { key: "persistence", label: "Session persistence", type: "choice" as const, none: "None", options: some({ cookie: "Cookie inserted by the firewall", source: "Source IP", "application-cookie": "Application cookie", header: "HTTP header" }) },
    { key: "persistenceName", label: "Cookie or header name", placeholder: "JSESSIONID", show: is("persistence", "application-cookie", "header", "cookie") },
    { key: "persistenceMinutes", label: "Persistence timeout (minutes)", type: "number" as const, placeholder: "30", show: (i: Item) => !!i.persistence },
    { key: "allBackups", label: "Use all backup servers at once", type: "check" as const, show: (i: Item) => ((i.servers as Item[] | undefined) ?? []).filter((s) => s.backup).length > 1 },
  ].map((f) => ({ ...f, tab: "Servers" })),
  ...[
    { key: "healthType", label: "Health check", type: "choice" as const, none: "TCP connect", options: some({ http: "HTTP request", tls: "TLS handshake", smtp: "SMTP", mysql: "MySQL", postgresql: "PostgreSQL", redis: "Redis", ldap: "LDAP", none: "None" }) },
    { key: "healthPath", label: "Path", placeholder: "/health", show: isHttp },
    { key: "healthMethod", label: "Method", type: "choice" as const, none: "GET", options: some({ HEAD: "HEAD", OPTIONS: "OPTIONS" }), show: isHttp },
    { key: "healthHost", label: "Host header", placeholder: "Name of the website", show: isHttp },
    { key: "healthStatus", label: "Expected status", placeholder: "200-399", show: isHttp },
    { key: "healthText", label: "Expected text", show: isHttp },
    { key: "healthUser", label: "Database user", show: is("healthType", "mysql", "postgresql"), help: "Without a password" },
    ...[
      seconds("healthSeconds", "Interval", "5"),
      seconds("healthTimeout", "Timeout", "5"),
      { key: "healthPort", label: "Port", type: "number" as const, placeholder: "Port of the server" },
      { key: "healthFall", label: "Failures until down", type: "number" as const, placeholder: "3" },
      { key: "healthRise", label: "Successes until up", type: "number" as const, placeholder: "2" },
      { key: "agentPort", label: "HAProxy agent port", type: "number" as const, placeholder: "Off" },
      { key: "passiveChecks", label: "Passive checks with real traffic", type: "check" as const },
      { key: "closeWhenDown", label: "Close connections when down", type: "check" as const },
    ].map((f) => ({ ...f, show: (i: Item) => i.healthType !== "none" })),
  ].map((f) => ({ ...f, tab: "Health checks" })),
  ...[
    { key: "serverTls", label: "TLS to the servers", type: "choice" as const, none: "Off", options: some({ verify: "On, verify the certificate", "no-verify": "On, accept any certificate" }) },
    { key: "serverName", label: "Server name (SNI)", placeholder: "Name that the visitor asks for", show: encrypted },
    { key: "clientCertificate", label: "Client certificate (mTLS)", type: "choice" as const, none: "None", options: certificates, show: encrypted },
    { key: "serverAuthority", label: "CA certificate", type: "file" as const, placeholder: "-----BEGIN CERTIFICATE-----", show: is("serverTls", "verify"), help: "Empty trusts public authorities" },
    { key: "proxyProtocol", label: "PROXY protocol", type: "choice" as const, none: "Off", options: some({ v1: "Version 1", v2: "Version 2" }), help: "Tells the servers the address of the visitor. They must expect it" },
    { key: "http2", label: "HTTP/2 to the servers", type: "check" as const, help: "Such as for gRPC" },
  ].map((f) => ({ ...f, tab: "TLS and protocol" })),
  ...[
    seconds("connectTimeout", "Connect timeout", "5"),
    seconds("responseTimeout", "Response timeout", "60", "For HTTP and HTTPS"),
    seconds("idleTimeout", "Idle timeout", "3600", "For TCP, TLS and WebSockets"),
    seconds("queueTimeout", "Queue timeout", "10"),
    { key: "retries", label: "Connection retries", type: "number" as const, placeholder: "3" },
    seconds("slowStart", "Slow start", "Off"),
    { key: "retryRequests", label: "Retry failed requests", type: "check" as const, help: "Only GET, HEAD and OPTIONS" },
    { key: "errorPage", label: "Error page (HTML)", type: "file" as const, placeholder: "<h1>Back soon</h1>" },
  ].map((f) => ({ ...f, tab: "Timeouts and errors" })),
];

/** What older settings mean in the words of the form. */
const shown = (i: Item): Item => ({
  ...i,
  persistence: i.persistence || (i.sticky ? "cookie" : undefined),
  healthType: i.healthType || (i.healthPath ? "http" : undefined),
  servers: ((i.servers as Item[] | undefined) ?? []).map(({ draining, disabled, ...s }) => ({ ...s, ...(disabled || draining ? { state: disabled ? "off" : "drain" } : {}) })),
});
const kept = ({ sticky: _, ...i }: Item): Item => ({
  ...i,
  servers: ((i.servers as Item[] | undefined) ?? []).map(({ state, instances, ...s }) => ({ ...s, ...(named(s) && instances ? { instances } : {}), ...(state === "drain" && { draining: true }), ...(state === "off" && { disabled: true }) })),
});

export function ServerPools() {
  const live = useQuery({ queryKey: ["published"], queryFn: () => take(client.GET("/status/published")), refetchInterval: 5000, enabled: onFirewall, retry: false });
  return (
    <CollectionPage
      name="serverPools"
      noun="load balancer"
      title="Load balancers"
      about="Shares traffic among servers. A policy or the reverse proxy sends traffic to it."
      empty="No load balancers yet. Add one here, or while you add a policy."
      fresh={() => ({ name: "", servers: [{ name: "server1", address: "", port: 80 }] })}
      columns={[
        nameColumn,
        {
          head: "Servers",
          cell: (i, c) => {
            const uses = c.policies.filter((p) => sentTo(c, p)?.pool === i.name).map((p) => p.name);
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
            const uses = c.policies.filter((p) => sentTo(c, p)?.pool === i.name).map((p) => p.name);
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
      convert={{ in: shown, out: kept }}
      fields={poolFields}
    />
  );
}
