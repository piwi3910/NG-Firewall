import { ArrowDown, ArrowUp, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { createPortal } from "react-dom";
import type { Config } from "./api";
import { Editor, type Field, type Item } from "./form";
import type { About } from "./help";
import { fileTypes } from "./known";
import { making } from "./making";
import { certificates } from "./objects";
import { addressObjects } from "./pages/collections";
import { clusters } from "./pages/kubernetesclusters";
import { pools } from "./policy";
import { live as onFirewall } from "./scope";
import { Button, Cell, IconButton, Table, Tag } from "./ui";

// The settings of a reverse proxy, in tabs, and the dialog of a route.

/** Gives fields the help behind their question marks, by key. */
const explained = (fields: Field[], help: Record<string, About>): Field[] => fields.map((f) => ({ ...f, help: help[`${f.key} ${f.label}`] ?? help[f.key] }));

const https = (i: Item) => (i.mode || "https") === "https";
const reads = (i: Item) => i.mode !== "tls-passthrough";
const list = (v: unknown) => (v as string[] | undefined) ?? [];
const addresses = addressObjects;
const ownAuthorities = making((c: Config) => (c.authorities ?? []).filter((a) => a.type === "own").map((a) => ({ value: a.name })), { kind: "authorities", with: { type: "own" } });

const limitFields = (at: Partial<Field>): Field[] => [
  { key: "limits.requests", label: "Rate limit (requests per client)", type: "number", placeholder: "No limit", ...at },
  { key: "limits.seconds", label: "Rate limit window (s)", type: "number", placeholder: "10", ...at, show: (i) => (at.show?.(i) ?? true) && Boolean(i["limits.requests"]) },
  { key: "limits.bodyKilobytes", label: "Max. body size (KB)", type: "number", placeholder: "No limit", ...at },
  { key: "limits.blockFileTypes", label: "Blocked file types", type: "list", only: true, any: "None", options: fileTypes, ...at },
];

const matchFields: Field[] = [
  { key: "name", label: "Name", placeholder: "X-Version" },
  { key: "value", label: "Value (* as wildcard)", placeholder: "Any value" },
];
const headerFields: Field[] = [
  { key: "name", label: "Header", placeholder: "X-Tenant" },
  { key: "value", label: "Value", placeholder: "Empty removes the header" },
];

const proxies = (i: Item) => (i.action || "proxy") === "proxy";
const redirects = (i: Item) => i.action === "redirect";
const responds = (i: Item) => i.action === "respond";

const limitHelp: Record<string, About> = {
  "limits.requests": { doc: "published-services#headers-limits-and-cache", text: "Requests that one client address may send within the window. Above it, the client gets status 429 with `Retry-After`. Empty means no limit, the range is 1 to 1,000,000.\n\nIPv6 clients count per /64 network. Behind a CDN or another proxy, set the real IP source first, or all clients share one counter. Example: `100`." },
  "limits.seconds": { doc: "published-services#headers-limits-and-cache", text: "Sliding window in which the requests are counted, from 1 to 86,400 seconds. Default 10.\n\nExample for a login page: 5 requests in `60` seconds." },
  "limits.bodyKilobytes": { doc: "published-services#headers-limits-and-cache", text: "Largest request body, such as an upload. Larger ones get status 413. Empty means no limit.\n\nWith a limit, requests without `Content-Length` (chunked) get status 411, because their size is not known beforehand. Streaming APIs such as gRPC need this empty. Example: `20480` for 20 MB. The value of a route replaces that of the reverse proxy." },
  "limits.blockFileTypes": { doc: "file-types#protect-your-websites", text: "File type objects that clients cannot request, by the extension in the path. They get status 403.\n\nOn the reverse proxy itself, together with a WAF profile, uploads of these types are refused too, by name and by content. Example: `executables`." },
};

const routeHelp: Record<string, About> = {
  ...limitHelp,
  name: "Name of the route in the configuration, the command line and the live status. Letters, digits, dots, dashes and underscores. Example: `api`.",
  match: { doc: "published-services#routes", text: "How the path of a request is compared. Paths are decoded and cleaned first, and are case-sensitive.\n\n- Prefix: the path and everything below it. `/api` matches `/api/v1`, not `/apis`\n- Exact: only this path\n- Regular expression: unanchored, so start with `^` and end with `$` where needed" },
  path: { doc: "published-services#routes", text: "Path to match, such as `/api`, or `^/user/([0-9]+)$` with a regular expression. Empty matches every path. The query string is not part of it." },
  hostNames: { doc: "published-services#routes", text: "Restricts the route to some of the hostnames of the reverse proxy. Empty means all of them. Wildcards such as `*.example.com` work." },
  methods: { doc: "published-services#routes", text: "HTTP methods that match, such as `GET` or `POST`. Empty means all. Use it to send writes to other servers than reads." },
  sources: { doc: "published-services#routes", text: "Address objects that the client must be in. Empty means any. With a real IP source, the real address counts.\n\nOther clients go on to the next route, so this is no access control by itself. Add a route below it that responds with status 403." },
  action: { doc: "published-services#routes", text: "What happens with a matching request.\n\n- Proxy: to a load balancer, optionally with another path. This is the default\n- Redirect: the client goes to another URL\n- Fixed response: the firewall answers itself, such as `503` during maintenance" },
  pool: { doc: "published-services#routes", text: "Load balancer for the requests of this route. Empty means the default backend, which is that of the reverse proxy." },
  rewrite: { doc: "published-services#routes", text: "Path that the servers get in place of the matched one. Empty keeps it.\n\n- Prefix `/api` with `/`: `/api/v1` becomes `/v1`\n- Regular expression `^/user/([0-9]+)$` with `/profile/\\1`: `/user/7` becomes `/profile/7`\n\nWith a prefix, `Location` and the cookie path in responses are corrected, and the servers get `X-Forwarded-Prefix`. Write a percent sign as `%25`." },
  location: { doc: "published-services#routes", text: "URL or path for the `Location` header. Placeholders: `{host}`, `{path}`, `{query}` and `{uri}`, which is path and query.\n\nExample: `https://www.example.com{uri}` keeps the page on another hostname." },
  "status Status code": { doc: "published-services#routes", text: "Status of the response.\n\n- Redirect: 302 by default. 301 and 308 are permanent and stay in the browser cache. 307 and 308 keep the method and the body\n- Fixed response: 200 by default, from 200 to 599" },
  contentType: { doc: "published-services#routes", text: "`Content-Type` of the fixed response. Default `text/plain`. Use `text/html` for a page." },
  text: { doc: "published-services#routes", text: "Body of the fixed response, up to 8,000 characters. Empty sends only the status. Responses with 204 and 304 never have a body." },
  headers: { doc: "published-services#routes", text: "Request headers that must all match. `*` in a value stands for anything, and an empty value only asks that the header exists. Example: `X-Version` with `2.*`." },
  query: { doc: "published-services#routes", text: "Query parameters that must all match. `*` in a value stands for anything, and an empty value only asks that the parameter exists. Example: `preview` with `1`." },
  percent: { doc: "published-services#routes", text: "Share of the otherwise matching requests that take this route, from 1 to 99. Empty means all. Use it for a canary release: 10 sends about a tenth to the new version.\n\nEach request is chosen by chance, so one client can get both versions." },
  hostHeader: { doc: "published-services#headers-limits-and-cache", text: "`Host` header that the servers get on this route. Empty means that of the reverse proxy. Example: `api.internal.example.com`." },
  disabled: "The route stays in the configuration, and requests skip it.",
};

const routeFields: Field[] = explained([
  { key: "name", label: "Name", placeholder: "api" },
  {
    key: "match",
    label: "Path match",
    type: "choice",
    none: "Prefix",
    options: () => [
      { value: "exact", label: "Exact" },
      { value: "regex", label: "Regular expression" },
    ],
  },
  { key: "path", label: "Path", placeholder: "Every path" },
  { key: "hostNames", label: "Hostnames", type: "list", placeholder: "All of the reverse proxy" },
  { key: "methods", label: "Methods", type: "list", placeholder: "All", options: () => ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].map((value) => ({ value })) },
  { key: "sources", label: "Source addresses", type: "list", only: true, any: "Any", options: addresses },
  {
    key: "action",
    label: "Action",
    type: "choice",
    none: "Proxy",
    options: () => [
      { value: "redirect", label: "Redirect" },
      { value: "respond", label: "Fixed response" },
    ],
  },
  { key: "pool", label: "Backend (load balancer)", type: "choice", none: "Default backend", options: pools, show: proxies },
  { key: "rewrite", label: "Path rewrite", placeholder: "Unchanged", show: (i) => proxies(i) && Boolean(i.path) },
  { key: "location", label: "Redirect to", placeholder: "https://www.example.com{uri}", show: redirects },
  { key: "status", label: "Status code", type: "choice", number: true, none: "302 Found", options: () => [["301", "Moved Permanently"], ["303", "See Other"], ["307", "Temporary Redirect"], ["308", "Permanent Redirect"]].map(([value, label]) => ({ value: value!, label: `${value} ${label}` })), show: redirects },
  { key: "status", label: "Status code", type: "number", placeholder: "200", show: responds },
  { key: "contentType", label: "Content type", placeholder: "text/plain", show: responds },
  { key: "text", label: "Body", type: "file", show: responds },
  { key: "headers", label: "Header match", type: "items", fields: matchFields, more: true },
  { key: "query", label: "Query parameter match", type: "items", fields: matchFields, more: true },
  { key: "percent", label: "Traffic weight (%)", type: "number", placeholder: "100", more: true },
  { key: "hostHeader", label: "Backend Host header", placeholder: "As in the reverse proxy", more: true, show: proxies },
  ...limitFields({ more: true }),
  { key: "disabled", label: "Disabled", type: "check", more: true },
], routeHelp);

const conditions = (r: Item) =>
  [
    list(r.hostNames).join(", "),
    r.path ? `${r.match === "regex" ? "~ " : r.match === "exact" ? "= " : ""}${String(r.path)}` : "",
    list(r.methods).join(", "),
    ...((r.headers as Item[] | undefined) ?? []).map((h) => `${String(h.name)}: ${String(h.value || "*")}`),
    ...((r.query as Item[] | undefined) ?? []).map((h) => `?${String(h.name)}=${String(h.value || "*")}`),
    list(r.sources).length ? `from ${list(r.sources).join(", ")}` : "",
    r.percent ? `${String(r.percent)}%` : "",
  ].filter(Boolean);
const target = (r: Item) =>
  redirects(r) ? `${String(r.status ?? 302)} to ${String(r.location ?? "")}` : responds(r) ? `Respond ${String(r.status ?? 200)}` : `${String(r.pool || "Default backend")}${r.rewrite ? `, as ${String(r.rewrite)}` : ""}`;

/** The routes of a reverse proxy, in their order. */
function Routes({ value, onChange, config }: { value: Item[]; onChange: (v: Item[]) => void; config: Config }) {
  const [open, setOpen] = useState<number | null>(null);
  const swap = (i: number, j: number) => onChange(value.map((r, k) => (k === i ? value[j]! : k === j ? value[i]! : r)));
  return (
    <div className="space-y-3">
      <Table head={["Order", "Name", "Match", "Action", ""]} empty="No routes. All requests go to the default backend.">
        {value.map((r, i) => (
          <tr key={String(r.name)} className={r.disabled ? "opacity-55" : ""}>
            <Cell className="w-0 whitespace-nowrap">
              <IconButton label={`Move ${String(r.name)} up`} disabled={i === 0} onClick={() => swap(i, i - 1)}><ArrowUp size={16} /></IconButton>
              <IconButton label={`Move ${String(r.name)} down`} disabled={i === value.length - 1} onClick={() => swap(i, i + 1)}><ArrowDown size={16} /></IconButton>
            </Cell>
            <Cell>{String(r.name)} {r.disabled ? <Tag>Disabled</Tag> : null}</Cell>
            <Cell>{conditions(r).length ? conditions(r).map((c) => <p key={c} className="font-mono text-xs break-all">{c}</p>) : "All requests"}</Cell>
            <Cell><span className="break-all">{target(r)}</span></Cell>
            <Cell className="w-0 whitespace-nowrap">
              <IconButton label={`Edit ${String(r.name)}`} onClick={() => setOpen(i)}><Pencil size={16} /></IconButton>
              <IconButton label={`Delete ${String(r.name)}`} onClick={() => onChange(value.filter((_, k) => k !== i))}><Trash2 size={16} /></IconButton>
            </Cell>
          </tr>
        ))}
      </Table>
      <Button onClick={() => setOpen(-1)}><Plus size={16} /> Add route</Button>
      {open !== null && createPortal(
        <Editor
          title={open < 0 ? "Add route" : `Edit route ${String(value[open]!.name)}`}
          action="Apply"
          fields={routeFields}
          initial={open < 0 ? { name: "" } : value[open]!}
          config={config}
          keyField="name"
          of="reverseProxies.routes"
          taken={value.filter((_, k) => k !== open).map((r) => String(r.name))}
          onClose={() => setOpen(null)}
          onSave={async (r) => onChange(open < 0 ? [...value, r] : value.map((x, k) => (k === open ? r : x)))}
        />,
        document.body,
      )}
    </div>
  );
}

/** What a certificate can be good for: the names of the website and of its routes. */
const certified = (i: Item) => ({ domains: [...new Set(list(i.hostNames))] });

const websiteHelp: Record<string, About> = {
  ...limitHelp,
  cluster: { doc: "kubernetes#ingresses-as-websites", text: "Cluster whose Ingresses and HTTPRoutes of the class `kuvryn-guard` add hostnames and paths, without a commit. It takes the place of a load balancer.\n\nOnly names that match the hostnames here are taken, such as `*.apps.example.com`. Names that something else on the firewall answers to are refused. The other settings here count for all of them." },
  clusterCertificates: { doc: "kubernetes#ingresses-as-websites", text: "Presents the TLS secret that an Ingress or Gateway names, such as one of cert-manager. The operator needs the right to read secrets for it. Other names get the certificate below. Default: off." },
  pool: { doc: "published-services#several-servers", text: "Load balancer with the servers that get the requests. It decides about balancing, health checks, sticky sessions and TLS to the servers. Routes can send some requests to another one." },
  mode: { doc: "published-services#tls", text: "Protocol between clients and the firewall.\n\n- HTTPS (TLS offload): the firewall decrypts. Routes, headers, cache and the WAF need this or HTTP. This is the default\n- HTTP: without TLS\n- TLS passthrough: the servers decrypt. The firewall only reads the hostname in the handshake (SNI)\n\nHTTPS and TLS passthrough can share port 443 with different hostnames." },
  hostNames: { doc: "published-services#tls", text: "Hostnames that the reverse proxy answers, such as `www.example.com` or `*.example.com`. Empty means any. A wildcard covers one or more labels, but not the domain itself.\n\nSeveral reverse proxies can share an address and port when their hostnames or path prefixes differ. The DNS names must point to the firewall." },
  certificate: { doc: "published-services#tls", text: "Server certificate for the TLS handshake. Automatic uses a configured certificate whose names cover the hostnames. New certificate takes the hostnames over.\n\nUntil an ACME certificate is issued, clients see a self-signed one." },
  path: { doc: "published-services#a-website", text: "Only requests at or below this path, such as `/shop`. Empty means all. Another reverse proxy or policy can have the rest of the same hostname. For several backends below one hostname, use routes." },
  redirectHttp: { doc: "published-services#a-website", text: "Also listens on port 80 and answers with a 301 redirect to HTTPS. ACME challenges on port 80 keep working. Default: off." },
  http3: { doc: "published-services#tls", text: "Offers HTTP/3 over QUIC on the same port with UDP, and announces it with the `Alt-Svc` header. Browsers fall back to HTTP/2. Default: off.\n\nIt applies to every website on the same address and port. Another service cannot use that UDP port." },
  routes: { doc: "published-services#routes", text: "Rules for some of the requests, by hostname, path, method, header, query, source address or weight. They are evaluated from top to bottom and the first match wins. Requests without a match go to the default backend." },
  certificates: { doc: "published-services#tls", text: "Further server certificates, chosen by SNI and by the key types that the client supports. Use them for other hostnames, or for an RSA certificate next to an elliptic curve one. Empty means none." },
  "tls.minimum": { doc: "published-services#tls", text: "Lowest TLS version that clients may negotiate. Default TLS 1.2. TLS 1.3 excludes clients such as Windows before 11 with system TLS and Android before 10. Older versions than 1.2 are never offered." },
  "tls.hstsDays": { doc: "published-services#tls", text: "Sends `Strict-Transport-Security`, so browsers use only HTTPS for this hostname for that many days, from 1 to 3,650. Empty sends nothing.\n\nBrowsers remember it, so going back to HTTP takes as long. Start with a few days, then use `365`." },
  "tls.hstsSubdomains": { doc: "published-services#tls", text: "Adds `includeSubDomains`. Every hostname below then needs HTTPS too, also those on other servers. Default: off." },
  "tls.hstsPreload": { doc: "published-services#tls", text: "Adds `preload`, which allows entry in the list that browsers ship with. Needs a max-age of 365 days or more and includeSubDomains. Removal from that list takes months. Default: off." },
  "tls.clientCertificates": { doc: "published-services#tls", text: "Mutual TLS: clients prove who they are with a certificate.\n\n- Disabled: no certificate is requested. This is the default\n- Required: requests without a valid one get status 403\n- Optional: the servers decide, with the placeholder `{certificate}` in a request header\n\nNeeds hostnames and a client CA. It excludes the cache." },
  "tls.clientAuthorities": { doc: "certificates#an-authority-of-your-own", text: "Own authorities of this firewall that sign client certificates. Every certificate for client authentication from them is accepted, and there is no revocation list.\n\nOpen the authority on the page Certificates to issue a `.p12` file for a device." },
  "tls.clientAuthorityCertificates": { doc: "published-services#tls", text: "CA certificates of an external PKI in PEM format, one or more, without private keys. Clients with a certificate from them are accepted, next to those of the chosen own authorities." },
  hostHeader: { doc: "published-services#headers-limits-and-cache", text: "`Host` header that the servers get. Empty keeps the one of the client. Set it for servers that only answer to an internal name, such as `app.internal.example.com`.\n\nRedirects to that name are corrected, and the original hostname is in `X-Forwarded-Host`." },
  securityHeaders: { doc: "published-services#headers-limits-and-cache", text: "Adds these headers to responses that lack them. Default: off.\n\n- `X-Content-Type-Options: nosniff`\n- `X-Frame-Options: SAMEORIGIN`\n- `Referrer-Policy: strict-origin-when-cross-origin`\n\nHSTS is on the tab TLS. Add a `Content-Security-Policy` as a response header." },
  requestHeaders: { doc: "published-services#headers-limits-and-cache", text: "Headers that are set before the request goes to the servers. They replace what the client sent, and an empty value removes the header.\n\nPlaceholders: `{client}` (address), `{host}`, `{path}`, `{uri}`, `{scheme}` and `{certificate}` (common name of the client certificate). Example: `X-Tenant` with `{host}`.\n\n`X-Forwarded-For`, `-Host`, `-Port` and `-Proto` are always set." },
  responseHeaders: { doc: "published-services#headers-limits-and-cache", text: "Headers that are set before the response goes to the client. They replace those of the servers, and an empty value removes the header. The placeholders are those of request headers.\n\nExample: `Server` without a value hides the software of the servers." },
  "visitorAddress.from": { doc: "published-services#headers-limits-and-cache", text: "Where the real client address is when a CDN or another proxy is in front of the firewall. Logs, rate limits, the WAF and `X-Forwarded-For` then use it. Default: the source address of the connection.\n\nThe PROXY protocol applies to every website on the same address and port. Source addresses in the policy still mean the proxy that connects." },
  "visitorAddress.trusted": { doc: "published-services#headers-limits-and-cache", text: "Address objects with the proxies whose header or PROXY protocol is believed. It is required, because any other client could forge its address. Example: an object with the networks of Cloudflare." },
  accounts: { doc: "published-services#headers-limits-and-cache", text: "Usernames and passwords for HTTP basic authentication. Empty means no authentication. The servers get the username in `X-Forwarded-User`, and not the password.\n\nFor users of the firewall, with a second factor, use pre-authentication in the policy. It excludes the cache." },
  compression: { doc: "published-services#headers-limits-and-cache", text: "Compresses text responses with gzip: HTML, CSS, JavaScript, JSON, XML and SVG. Responses that the servers compressed stay as they are. Brotli is not available. Default: off." },
  cacheMegabytes: { doc: "published-services#headers-limits-and-cache", text: "Memory for cached responses, from 1 to 1,024 MB for each backend. Empty turns the cache off. Only responses that `Cache-Control` allows are kept, up to 8 MB each.\n\nNot together with basic authentication or client certificates. A commit that changes the proxy empties it. Example: `64`." },
  cacheSeconds: { doc: "published-services#headers-limits-and-cache", text: "Longest time that a response is served from the cache, from 1 to 86,400 seconds. Default 60. A shorter `max-age` of the server wins." },
};

export const websiteFields: Field[] = explained([
  { key: "pool", label: "Backend (load balancer)", type: "choice", options: pools, show: (i) => !i.cluster },
  { key: "cluster", label: "Kubernetes Ingress source", type: "choice", none: "None", options: clusters, show: (i) => onFirewall && !i.pool && reads(i) },
  { key: "clusterCertificates", label: "Use TLS secrets of the cluster", type: "check", show: (i) => Boolean(i.cluster) && https(i) },
  {
    key: "mode",
    label: "Frontend protocol",
    type: "choice",
    options: () => [
      { value: "https", label: "HTTPS (TLS offload)" },
      { value: "http", label: "HTTP" },
      { value: "tls-passthrough", label: "TLS passthrough (SNI routing)" },
    ],
  },
  { key: "hostNames", label: "Hostnames", type: "list", placeholder: "Any, or www.example.com" },
  { key: "certificate", label: "Certificate", type: "choice", none: "Automatic (SNI)", options: certificates, show: https, with: certified },
  { key: "path", label: "Path prefix", placeholder: "Every path", show: (i) => reads(i) && !i.cluster },
  { key: "redirectHttp", label: "Redirect HTTP to HTTPS", type: "check", show: https },
  { key: "http3", label: "HTTP/3 (QUIC)", type: "check", show: https },
  { key: "routes", tab: "Routes", label: "Routes (first match wins)", type: "own", show: reads, edit: (v, set, config) => <Routes value={(v as Item[] | undefined) ?? []} onChange={set} config={config} /> },
  { key: "certificates", tab: "TLS", label: "Additional certificates (SNI)", type: "list", only: true, any: "None", options: certificates, show: https, with: certified },
  { key: "tls.minimum", tab: "TLS", label: "Minimum TLS version", type: "choice", none: "TLS 1.2", options: () => [{ value: "1.3", label: "TLS 1.3" }], show: https },
  { key: "tls.hstsDays", tab: "TLS", label: "HSTS max-age (days)", type: "number", placeholder: "Off", show: https },
  { key: "tls.hstsSubdomains", tab: "TLS", label: "HSTS includeSubDomains", type: "check", show: (i) => https(i) && Boolean(i["tls.hstsDays"]) },
  { key: "tls.hstsPreload", tab: "TLS", label: "HSTS preload", type: "check", show: (i) => https(i) && Boolean(i["tls.hstsDays"]) },
  {
    key: "tls.clientCertificates",
    tab: "TLS",
    label: "Client certificates (mTLS)",
    type: "choice",
    none: "Disabled",
    options: () => [
      { value: "required", label: "Required" },
      { value: "optional", label: "Optional" },
    ],
    show: https,
  },
  { key: "tls.clientAuthorities", tab: "TLS", label: "Client CA", type: "list", only: true, any: "Choose an own authority", options: ownAuthorities, show: (i) => https(i) && Boolean(i["tls.clientCertificates"]) },
  { key: "tls.clientAuthorityCertificates", tab: "TLS", label: "Client CA certificates (PEM)", type: "file", placeholder: "-----BEGIN CERTIFICATE-----", show: (i) => https(i) && Boolean(i["tls.clientCertificates"]) },
  { key: "hostHeader", tab: "Headers", label: "Backend Host header", placeholder: "As the client sent it", show: reads },
  { key: "securityHeaders", tab: "Headers", label: "Add security headers", type: "check", show: reads },
  { key: "requestHeaders", tab: "Headers", label: "Request headers", type: "items", fields: headerFields, show: reads },
  { key: "responseHeaders", tab: "Headers", label: "Response headers", type: "items", fields: headerFields, show: reads },
  ...limitFields({ tab: "Access", show: reads }),
  {
    key: "visitorAddress.from",
    tab: "Access",
    label: "Real IP source",
    type: "choice",
    none: "Connection",
    options: () => [
      { value: "x-forwarded-for", label: "X-Forwarded-For" },
      { value: "x-real-ip", label: "X-Real-IP" },
      { value: "cf-connecting-ip", label: "CF-Connecting-IP (Cloudflare)" },
      { value: "true-client-ip", label: "True-Client-IP" },
      { value: "proxy-protocol", label: "PROXY protocol" },
    ],
  },
  { key: "visitorAddress.trusted", tab: "Access", label: "Trusted proxies", type: "list", only: true, any: "Choose address objects", options: addresses, show: (i) => Boolean(i["visitorAddress.from"]) },
  { key: "accounts", tab: "Access", label: "Basic authentication", type: "items", of: "reverseProxies.accounts", show: reads, fields: [{ key: "name", label: "User" }, { key: "password", label: "Password", type: "password" }] },
  { key: "compression", tab: "Performance", label: "gzip compression", type: "check", show: reads },
  { key: "cacheMegabytes", tab: "Performance", label: "Cache size (MB)", type: "number", placeholder: "Off", show: reads },
  { key: "cacheSeconds", tab: "Performance", label: "Cache TTL (s)", type: "number", placeholder: "60", show: (i) => reads(i) && Boolean(i.cacheMegabytes) },
], websiteHelp);
