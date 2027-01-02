import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { type Config, client, take } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import type { Field, Item } from "../form";
import { making } from "../making";
import { bytes, Tag } from "../ui";
import { names } from "./collections";
import { clusters, useClusters } from "./kubernetesclusters";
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

/** Where the servers come from, next to the list here. */
const own = "firewall";
/** The form asks for a place and then for what is there, and the settings have one object for both. */
const followed = {
  in: (i: Item): Item => {
    const k = i.kubernetes as { cluster?: string; namespace?: string; service?: string; container?: string; port?: string; reach?: string } | undefined;
    if (!k) return i;
    return { ...i, source: k.container ? own : k.cluster, container: k.container, service: k.service && `${k.namespace || "default"}/${k.service}`, port: k.port, reach: k.reach };
  },
  out: ({ source, container, service, port, reach, ...i }: Item): Item => {
    if (!source) return { ...i, kubernetes: undefined };
    const [name, namespace] = String(service ?? "").split("/").reverse();
    const from = source === own ? { container } : { cluster: source, namespace: namespace || undefined, service: name, reach: reach || undefined };
    return { ...i, servers: [], kubernetes: { ...from, port: port ? String(port) : undefined } };
  },
};

export function ServerPools() {
  const around = useClusters();
  const servicesOf = (i: Item) => around.data?.find((k) => k.name === i.source)?.services ?? [];
  const live = useQuery({ queryKey: ["published"], queryFn: () => take(client.GET("/status/published")), refetchInterval: 5000, enabled: onFirewall, retry: false });
  return (
    <CollectionPage
      name="serverPools"
      noun="load balancer"
      title="Load balancer"
      about="Each shares the work among servers inside, also called a server pool, and checks which of them work. A policy or the reverse proxy sends traffic to it."
      empty="No load balancers yet. Add one here, or while you add a policy."
      fresh={() => ({ name: "", servers: [{ name: "server1", address: "", port: 80 }] })}
      convert={followed}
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
            const k = i.kubernetes as { cluster?: string; namespace?: string; service?: string; container?: string } | undefined;
            if (k) return k.container ? k.container : <>{k.namespace || "default"}/{k.service} in <Link to={openAt("/kubernetes-clusters", "kubernetesClusters", k.cluster)}>{k.cluster}</Link></>;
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
          key: "source",
          label: "Server source",
          type: "choice",
          none: "Static list",
          options: making((c) => [{ value: own, label: "Container or VM on this firewall" }, ...clusters(c).map((k) => ({ ...k, label: `Kubernetes cluster ${k.value}` }))], "kubernetesClusters"),
          show: () => onFirewall,
          help: {
            text: "Where the backend servers come from.\n- Static list: the addresses that you enter here. This is the default\n- Container or VM on this firewall: its current address, also after a change\n- A Kubernetes cluster: the ready endpoints of a service, updated by the operator without a commit",
            doc: "kubernetes#services-behind-a-load-balancer",
          },
          then: () => ({ container: undefined, service: undefined, port: undefined, reach: undefined }),
        },
        {
          key: "container",
          label: "Container or VM",
          type: "choice",
          options: (c) => [...(c.containers ?? []), ...(c.virtualMachines ?? [])].map((x) => ({ value: x.name })),
          show: (i) => i.source === own,
          path: ["kubernetes", "container"],
        },
        {
          key: "service",
          label: "Service",
          placeholder: "shop/web",
          options: (_, i) => servicesOf(i).map((s) => ({ value: `${s.namespace}/${s.name}` })),
          show: (i) => !!i.source && i.source !== own,
          path: ["kubernetes", "service"],
          help: { text: "Namespace and name of the Kubernetes service, such as shop/web. Without a namespace it is default. Pods that are ready become servers, up to 64, and follow without a commit", doc: "kubernetes#services-behind-a-load-balancer" },
        },
        {
          key: "port",
          label: "Port",
          placeholder: "80",
          options: (_, i) => (servicesOf(i).find((s) => `${s.namespace}/${s.name}` === i.service)?.ports ?? []).map((p) => ({ value: String(p.port), label: p.name })),
          show: (i) => !!i.source,
          path: ["kubernetes", "port"],
          help: { text: "Number or name of the port of the service, such as 80 or http. Empty works when the service has only one. A container or VM needs the number on which it listens", doc: "kubernetes#services-behind-a-load-balancer" },
        },
        {
          key: "reach",
          label: "Service access",
          type: "choice",
          none: "Automatic",
          options: () => [
            { value: "node-port", label: "NodePort" },
            { value: "load-balancer", label: "LoadBalancer address" },
            { value: "pod", label: "Pod endpoints" },
          ],
          show: (i) => !!i.source && i.source !== own,
          path: ["kubernetes", "reach"],
          help: { text: "NodePort goes to the nodes where ready pods run. LoadBalancer goes to the address that the cluster gave the service. Pod endpoints need a route to the pod network, such as over BGP. Automatic takes the first of these that the service has", doc: "kubernetes#services-behind-a-load-balancer" },
        },
        {
          key: "servers",
          label: "Servers",
          type: "items",
          show: (i) => !i.source,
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
