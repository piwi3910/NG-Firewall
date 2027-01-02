import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { type Config, client, take } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import type { Field, Item } from "../form";
import { making } from "../making";
import { bytes, Tag } from "../ui";
import { certificates } from "../objects";
import { addressObjects } from "./collections";
import { clusters, useClusters } from "./kubernetesclusters";
import { openAt, sentTo } from "../policy";
import { live as onFirewall } from "../scope";

export const nameField: Field = { key: "name", label: "Name", placeholder: "Letters, digits, - and _" };
export const descriptionField: Field = { key: "description", label: "Description", help: "Free text, such as the owner or a ticket number. It shows below the name in lists and has no effect." };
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
const seconds = (key: string, label: string, placeholder: string, help: string): Field => ({ key, label: `${label} (seconds)`, type: "number", placeholder, help });

/** Help without a heading of its own leads to the one about its tab. */
const about = (doc: string) => (f: Field): Field => ({ ...f, help: typeof f.help === "string" ? { text: f.help, doc } : f.help, ...(f.fields && { fields: f.fields.map(about(doc)) }) });

/** The form of a load balancer. Its tabs keep it on one screen. */
const poolFields = (servicesOf: (i: Item) => { name: string; namespace?: string; ports: { port: number; name?: string }[] }[]): Field[] => [
  nameField,
  descriptionField,
  ...([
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
      help: { text: "Container or virtual machine of this firewall that gets the traffic. The load balancer uses its current address, also after a change. To share the traffic among several, use a static list.", doc: "kubernetes#containers-on-the-firewall" },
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
  ] satisfies Field[]),
  ...[
    {
      key: "servers", label: "Backend servers", type: "items" as const, help: "Servers that share the traffic, each with a weight, connection limit and admin state of its own. An address object or a hostname can stand for several servers.", show: (i: Item) => !i.source, fresh: { name: "", address: "", port: 80 }, of: "serverPools.servers",
      fields: [
        { key: "name", label: "Name", help: "Name of the server in the live status, the logs and the health check alerts, unique within this load balancer. Example: `web1`." },
        {
          key: "address", label: "Address", options: addressObjects,
          help: { text: "IPv4 or IPv6 address, hostname or address object of the server.\n\n- An address object adds one backend server for each of its addresses.\n- A hostname is resolved continuously, so a DHCP or container address may change.\n\nExample: `192.168.1.10` or `web.example.com`.", doc: "load-balancer#share-traffic-among-servers" },
        },
        { key: "port", label: "Port", type: "number", help: "TCP port the server listens on, 1 to 65535. It can differ from the port of the frontend. Example: `8080`." },
        { key: "weight", label: "Weight", type: "number", placeholder: "1", help: "Share of the traffic relative to the other servers, 1 to 256. Empty means 1. A server with weight 2 gets twice as many requests as one with weight 1." },
        { key: "maxConnections", label: "Connection limit", type: "number", placeholder: "Unlimited", help: "Concurrent connections, or concurrent requests for HTTP and HTTPS, that the server gets (`maxconn`), 1 to 100000. Further requests wait in the queue until the queue timeout. Empty means unlimited. The algorithm First available needs it." },
        {
          key: "state", label: "Admin state", type: "choice", none: "Ready", options: some({ drain: "Drain", off: "Maintenance" }),
          help: { text: "- Ready: receives traffic while its health check succeeds.\n- Drain: keeps existing sessions and clients with cookie persistence, and gets no new ones.\n- Maintenance: receives no traffic and is not checked.\n\nThe status page changes this at once, without a commit of the draft.", doc: "load-balancer#take-a-server-out" },
        },
        { key: "instances", label: "DNS instances", type: "number", placeholder: "1", show: named, help: "Number of A or AAAA records of the hostname that are used as servers of their own (`server-template`), 1 to 64. Use it for a headless Kubernetes service or round robin DNS. Empty means 1, so only one address is used. Example: `10`." },
        { key: "backup", label: "Backup", type: "check", help: "Gets traffic only when no other server is up. With several, only the first backup server works unless all of them are allowed to." },
      ] satisfies Field[],
    },
    {
      key: "balance", label: "Load balancing algorithm", type: "choice" as const, none: "Round robin",
      options: some({ "least-connections": "Least connections", source: "Source IP hash", random: "Random (power of two choices)", first: "First available", path: "URI hash", parameter: "URL parameter hash", header: "Header hash" }),
      help: {
        text: "How the backend server for a new request or connection is chosen.\n\n- Round robin: each in turn, by weight. Best for short requests.\n- Least connections: the one with the fewest connections. Best for long sessions, such as databases and WebSockets.\n- Source IP hash: the same server for the same client address.\n- Random: the less loaded of two random servers.\n- First available: fills one server up to its maximum connections before the next.\n- URI, URL parameter and header hash: the same server for the same value, such as for caches. Only for HTTP and HTTPS.\n\nThe hashes are consistent: a server that fails moves only its own clients.",
        doc: "load-balancer#share-traffic-among-servers",
      },
    },
    { key: "balanceBy", label: "Hash key", placeholder: "user", show: is("balance", "parameter", "header"), help: "Name of the URL parameter or HTTP header whose value is hashed. Requests without it are distributed by round robin. Example: `user` for `/cart?user=42`, or `X-Tenant`." },
    {
      key: "persistence", label: "Session persistence", type: "choice" as const, none: "Disabled",
      options: some({ cookie: "Cookie insert (sticky sessions)", source: "Source IP", "application-cookie": "Application cookie", header: "HTTP header" }),
      help: {
        text: "Keeps a client on the same backend server. Needed when sessions are stored on the server.\n\n- Cookie insert: the load balancer adds a cookie of its own. It survives restarts and a cluster failover.\n- Source IP: a stick table with the client address, also for TCP.\n- Application cookie: learns a cookie that the application sets.\n- HTTP header: a header of the request.\n\nOnly Source IP works for TCP and TLS. When the server goes down, the client moves to another one.",
        doc: "load-balancer#session-persistence",
      },
    },
    { key: "persistenceName", label: "Cookie or header name", placeholder: "JSESSIONID", show: is("persistence", "application-cookie", "header", "cookie"), help: "Name of the cookie or header that identifies the session. Required for Application cookie and HTTP header. For Cookie insert it is the name of the cookie that is added, and empty generates one. Example: `JSESSIONID` or `X-Session-Id`." },
    { key: "persistenceMinutes", label: "Persistence timeout (minutes)", type: "number" as const, placeholder: "30", show: (i: Item) => !!i.persistence, help: "Time without traffic after which the client may get another server, 1 to 43200 (30 days). Empty means 30. For Cookie insert, empty means until the browser closes." },
    { key: "allBackups", label: "Use all backup servers", type: "check" as const, show: (i: Item) => ((i.servers as Item[] | undefined) ?? []).filter((s) => s.backup).length > 1, help: "Distributes traffic among all backup servers when no regular server is up (`option allbackups`). Otherwise only the first backup server is used." },
  ].map((f) => about(f.key.startsWith("persistence") ? "load-balancer#session-persistence" : "load-balancer#share-traffic-among-servers")(f)),
  ...[
    {
      key: "healthType", label: "Health check type", type: "choice" as const, none: "TCP connect", options: some({ http: "HTTP", tls: "TLS handshake", smtp: "SMTP", mysql: "MySQL", postgresql: "PostgreSQL", redis: "Redis", ldap: "LDAP", none: "Disabled" }),
      help: {
        text: "Active check that decides whether a server is up.\n\n- TCP connect: the port accepts connections.\n- HTTP: a request must return the expected status and content.\n- TLS handshake: the server completes a handshake.\n- SMTP, MySQL, PostgreSQL, Redis, LDAP: the server answers the protocol.\n- Disabled: the server always counts as up.\n\nUse HTTP for websites, because an application can fail while its port is still open.",
        doc: "load-balancer#health-checks",
      },
    },
    { key: "healthPath", label: "Request path", placeholder: "/health", show: isHttp, help: "Path of the HTTP health check. Required. Choose one that also tests what the application depends on, and that needs no login. Example: `/health`." },
    { key: "healthMethod", label: "Request method", type: "choice" as const, none: "GET", options: some({ HEAD: "HEAD", OPTIONS: "OPTIONS" }), show: isHttp, help: "HTTP method of the check. HEAD saves bandwidth, but has no body, so expected content needs GET." },
    { key: "healthHost", label: "Host header", placeholder: "First hostname", show: isHttp, help: "Value of the Host header in the check. Empty uses the first hostname of the website, or `localhost` without one. Set it when the server has several virtual hosts. Example: `shop.example.com`." },
    { key: "healthStatus", label: "Expected status codes", placeholder: "200-399", show: isHttp, help: "HTTP status codes that count as healthy, as codes and ranges with commas. Empty means 200-399. Example: `200-299,401`." },
    { key: "healthText", label: "Expected content", show: isHttp, help: "Text that the response body must contain, up to 200 characters, case sensitive. Empty does not check the body. Example: `\"status\":\"ok\"`." },
    { key: "healthUser", label: "Database user", show: is("healthType", "mysql", "postgresql"), help: "User the check logs in as. It needs no password and no privileges. Required for PostgreSQL. For MySQL, empty only reads the greeting of the server. Example: `haproxy`." },
    ...[
      seconds("healthSeconds", "Health check interval", "5", "Time between two checks of a server, 1 to 3600. Empty means 5. Interval times fall threshold is how long a failed server can still get traffic."),
      seconds("healthTimeout", "Health check timeout", "5", "Time for the server to answer a check before it counts as failed, 1 to 300. Empty means 5."),
      { key: "healthPort", label: "Health check port", type: "number" as const, placeholder: "Server port", help: "TCP port for the checks, 1 to 65535. Empty uses the port of the server. Set it when the application has a management port. Example: `8081`." },
      { key: "healthFall", label: "Fall threshold", type: "number" as const, placeholder: "3", help: "Consecutive failed checks until the server is down (`fall`), 1 to 100. Empty means 3. Lower values react faster, higher values ignore short problems." },
      { key: "healthRise", label: "Rise threshold", type: "number" as const, placeholder: "2", help: "Consecutive successful checks until a server that was down is up again (`rise`), 1 to 100. Empty means 2." },
      { key: "agentPort", label: "Agent check port", type: "number" as const, placeholder: "Disabled", help: "TCP port of a HAProxy agent on the server, 1 to 65535. The agent answers with text that sets the weight or state, such as `50%`, `drain`, `maint` or `up`. Empty disables agent checks." },
      { key: "passiveChecks", label: "Passive health checks", type: "check" as const, help: "Also watches the real traffic (`observe`). After 10 consecutive errors, such as refused connections or 5xx responses, the server is marked down without waiting for the next check. The active checks bring it back." },
      { key: "closeWhenDown", label: "Close sessions on server down", type: "check" as const, help: "Terminates established sessions when the server is marked down (`on-marked-down shutdown-sessions`), so that clients reconnect to another one. Recommended for databases with a primary and a backup." },
    ].map((f) => ({ ...f, show: (i: Item) => i.healthType !== "none" })),
  ].map((f) => about("load-balancer#health-checks")({ ...f, tab: "Health checks" })),
  ...[
    {
      key: "serverTls", label: "Backend TLS", type: "choice" as const, none: "Disabled", options: some({ verify: "TLS, verify certificate", "no-verify": "TLS, skip certificate verification" }),
      help: { text: "Encrypts the connection from the firewall to the backend servers. This is re-encryption when the frontend terminates TLS.\n\n- Verify: the certificate must be valid for the SNI hostname and signed by a trusted CA.\n- Skip verification: encrypted, but without protection against a man in the middle. Only for self-signed certificates on a trusted network.\n\nNot available with TLS passthrough and TCP, where the client and server encrypt themselves.", doc: "load-balancer#encryption-and-protocols" },
    },
    { key: "serverName", label: "SNI hostname", placeholder: "Requested hostname", show: encrypted, help: "Hostname sent in the TLS handshake (Server Name Indication), and the one the server certificate must match. Empty uses the hostname that the client requested, or the address of the server if it is a hostname. Example: `app.internal.example.com`." },
    { key: "clientCertificate", label: "Client certificate (mTLS)", type: "choice" as const, none: "None", options: certificates, show: encrypted, help: "Certificate that the firewall presents to the backend servers for mutual TLS. Choose one from Certificates." },
    { key: "serverAuthority", label: "CA certificate (PEM)", type: "file" as const, placeholder: "-----BEGIN CERTIFICATE-----", show: is("serverTls", "verify"), help: "CA certificates that may sign the server certificates, in PEM format. Several can follow each other. Empty trusts the public CAs of Debian. Use it for a private CA." },
    { key: "proxyProtocol", label: "PROXY protocol", type: "choice" as const, none: "Disabled", options: some({ v1: "Version 1 (text)", v2: "Version 2 (binary)" }), help: { text: "Sends the original client address and port to the server at the start of each connection, for TCP and HTTP. Without it, servers see the address of the firewall, and for HTTP also get the client address in `X-Forwarded-For`.\n\nThe server must be configured to accept it, such as `listen 80 proxy_protocol` in nginx. Otherwise every connection fails.", doc: "load-balancer#encryption-and-protocols" } },
    { key: "http2", label: "HTTP/2 to backend servers", type: "check" as const, help: "Negotiates HTTP/2 with ALPN when backend TLS is enabled, and falls back to HTTP/1.1. Without TLS it uses h2c with prior knowledge, so every server must support it. Required for gRPC." },
  ].map((f) => about("load-balancer#encryption-and-protocols")({ ...f, tab: "TLS and protocol" })),
  ...[
    seconds("connectTimeout", "Connect timeout", "5", "Time to establish the TCP connection to a server, 1 to 300. Empty means 5. Afterwards the connection is retried."),
    seconds("responseTimeout", "Server response timeout", "60", "Maximum time without data from the server while it processes a request, 1 to 86400. Empty means 60. Clients then get 504. Increase it for slow reports or long polling. Only for HTTP and HTTPS."),
    seconds("idleTimeout", "Idle timeout", "3600", "Time without data in either direction until an established session is closed, 1 to 604800. Empty means 3600. For TCP, TLS and WebSockets."),
    seconds("queueTimeout", "Queue timeout", "10", "Time a request waits while all servers are at their maximum connections, 1 to 3600. Empty means 10. Clients then get 503."),
    { key: "retries", label: "Connection retries", type: "number" as const, placeholder: "3", help: "Attempts after a failed connection to a server, 0 to 100. Empty means 3. Each retry goes to another server where possible (`redispatch`)." },
    { ...seconds("slowStart", "Slow start", "Disabled", "Time in which a server that is up again gets its full weight gradually, 1 to 3600. It protects servers with cold caches. Empty gives the full weight at once."), show: (i: Item) => i.healthType !== "none" },
    { key: "retryRequests", label: "Retry idempotent requests", type: "check" as const, help: "Sends GET, HEAD and OPTIONS requests to a server again after an empty response, a response timeout, or 502, 503 or 504 (layer 7 retry). Other methods are never repeated, because they could be executed twice. Only for HTTP and HTTPS." },
    { key: "errorPage", label: "Custom 503 page (HTML)", type: "file" as const, placeholder: "<h1>Maintenance</h1>", help: { text: "HTML that clients get with status 503 while no backend server is up, up to 16000 bytes. Images and styles must be inline or come from another website. Empty sends the default page. Only for HTTP and HTTPS.", doc: "load-balancer#timeouts-retries-and-error-page" } },
  ].map((f) => about("load-balancer#timeouts-retries-and-error-page")({ ...f, tab: "Timeouts and retries" })),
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
      title="Load balancers"
      about={{ text: "Each entry is a backend: a pool of servers with its load balancing algorithm, session persistence and health checks. It receives traffic when a policy or a reverse proxy refers to it, and several can share one.\n\nIt runs on HAProxy, for HTTP, HTTPS, TLS and TCP.", doc: "load-balancer" }}
      empty="No load balancers yet. Add one here, or while you add a policy."
      fresh={() => ({ name: "", servers: [{ name: "server1", address: "", port: 80 }] })}
      columns={[
        nameColumn,
        {
          head: "Backend servers",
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
          head: "Throughput", live: true,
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
      convert={{ in: (i) => followed.in(shown(i)), out: (i) => followed.out(kept(i)) }}
      fields={poolFields(servicesOf)}
    />
  );
}
