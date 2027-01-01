import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { type Config, client, take } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import type { Field, Item } from "../form";
import { bytes, Tag } from "../ui";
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

export function ServerPools() {
  const live = useQuery({ queryKey: ["published"], queryFn: () => take(client.GET("/status/published")), refetchInterval: 5000, enabled: onFirewall, retry: false });
  return (
    <CollectionPage
      name="serverPools"
      noun="load balancer"
      title="Load balancer"
      about="Each shares the work among servers inside, also called a server pool, and checks which of them work. A policy or the reverse proxy sends traffic to it."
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
          entry: "server",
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
