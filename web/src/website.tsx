import { ArrowDown, ArrowUp, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { createPortal } from "react-dom";
import type { Config } from "./api";
import { Editor, type Field, type Item } from "./form";
import { making } from "./making";
import { certificates } from "./objects";
import { names } from "./pages/collections";
import { pools } from "./policy";
import { Button, Cell, IconButton, Table, Tag } from "./ui";

// The settings of a reverse proxy, in tabs, and the dialog of a route.

const https = (i: Item) => (i.mode || "https") === "https";
const reads = (i: Item) => i.mode !== "tls-passthrough";
const list = (v: unknown) => (v as string[] | undefined) ?? [];
const addresses = names("addresses");
const ownAuthorities = making((c: Config) => (c.authorities ?? []).filter((a) => a.type === "own").map((a) => ({ value: a.name })), { kind: "authorities", with: { type: "own" } });

const limitFields = (at: Partial<Field>): Field[] => [
  { key: "limits.requests", label: "Requests per client, at most", type: "number", placeholder: "No limit", ...at },
  { key: "limits.seconds", label: "In this many seconds", type: "number", placeholder: "10", ...at, show: (i) => (at.show?.(i) ?? true) && Boolean(i["limits.requests"]) },
  { key: "limits.bodyKilobytes", label: "Largest upload in KB", type: "number", placeholder: "No limit", ...at },
];

const matchFields: Field[] = [
  { key: "name", label: "Name", placeholder: "X-Version" },
  { key: "value", label: "Value, * for anything", placeholder: "Any value" },
];
const headerFields: Field[] = [
  { key: "name", label: "Header", placeholder: "X-Tenant" },
  { key: "value", label: "Value", placeholder: "Empty removes the header" },
];

const proxies = (i: Item) => (i.action || "proxy") === "proxy";
const redirects = (i: Item) => i.action === "redirect";
const responds = (i: Item) => i.action === "respond";

const routeFields: Field[] = [
  { key: "name", label: "Name", placeholder: "api" },
  {
    key: "match",
    label: "Compare the path",
    type: "choice",
    none: "Prefix",
    options: () => [
      { value: "exact", label: "Exact" },
      { value: "regex", label: "Regular expression" },
    ],
  },
  { key: "path", label: "Path", placeholder: "Every path" },
  { key: "hostNames", label: "Host names", type: "list", placeholder: "All of the reverse proxy" },
  { key: "methods", label: "Methods", type: "list", placeholder: "All", options: () => ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].map((value) => ({ value })) },
  { key: "sources", label: "Source addresses", type: "list", only: true, any: "Any", options: addresses },
  {
    key: "action",
    label: "Action",
    type: "choice",
    none: "Proxy to servers",
    options: () => [
      { value: "redirect", label: "Redirect" },
      { value: "respond", label: "Respond here" },
    ],
  },
  { key: "pool", label: "Servers (load balancer)", type: "choice", none: "Those of the reverse proxy", options: pools, show: proxies },
  { key: "rewrite", label: "Rewrite path to", placeholder: "Unchanged", show: (i) => proxies(i) && Boolean(i.path), help: "/ leaves the path above out" },
  { key: "location", label: "Redirect to", placeholder: "https://www.example.com{uri}", show: redirects, help: "{host}, {path}, {query} and {uri} come from the request" },
  { key: "status", label: "Status code", type: "choice", number: true, none: "302 Found", options: () => [["301", "Moved Permanently"], ["303", "See Other"], ["307", "Temporary Redirect"], ["308", "Permanent Redirect"]].map(([value, label]) => ({ value: value!, label: `${value} ${label}` })), show: redirects },
  { key: "status", label: "Status code", type: "number", placeholder: "200", show: responds },
  { key: "contentType", label: "Content type", placeholder: "text/plain", show: responds },
  { key: "text", label: "Body", type: "file", show: responds },
  { key: "headers", label: "Only with these headers", type: "items", fields: matchFields, more: true },
  { key: "query", label: "Only with these query parameters", type: "items", fields: matchFields, more: true },
  { key: "percent", label: "Share of the requests in %", type: "number", placeholder: "100", more: true, help: "For a canary release" },
  { key: "hostHeader", label: "Host header for the servers", placeholder: "As in the reverse proxy", more: true, show: proxies },
  ...limitFields({ more: true }),
  { key: "disabled", label: "Off", type: "check", more: true },
];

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
  redirects(r) ? `${String(r.status ?? 302)} to ${String(r.location ?? "")}` : responds(r) ? `Respond ${String(r.status ?? 200)}` : `${String(r.pool || "Same servers")}${r.rewrite ? `, as ${String(r.rewrite)}` : ""}`;

/** The routes of a reverse proxy, in their order. */
function Routes({ value, onChange, config }: { value: Item[]; onChange: (v: Item[]) => void; config: Config }) {
  const [open, setOpen] = useState<number | null>(null);
  const swap = (i: number, j: number) => onChange(value.map((r, k) => (k === i ? value[j]! : k === j ? value[i]! : r)));
  return (
    <div className="space-y-3">
      <Table head={["Order", "Name", "Match", "Action", ""]} empty="No routes. All requests go to the load balancer of the reverse proxy.">
        {value.map((r, i) => (
          <tr key={String(r.name)} className={r.disabled ? "opacity-55" : ""}>
            <Cell className="w-0 whitespace-nowrap">
              <IconButton label={`Move ${String(r.name)} up`} disabled={i === 0} onClick={() => swap(i, i - 1)}><ArrowUp size={16} /></IconButton>
              <IconButton label={`Move ${String(r.name)} down`} disabled={i === value.length - 1} onClick={() => swap(i, i + 1)}><ArrowDown size={16} /></IconButton>
            </Cell>
            <Cell>{String(r.name)} {r.disabled ? <Tag>off</Tag> : null}</Cell>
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

export const websiteFields: Field[] = [
  { key: "pool", label: "Servers (load balancer)", type: "choice", options: pools },
  {
    key: "mode",
    label: "Protocol",
    type: "choice",
    options: () => [
      { value: "https", label: "HTTPS, decrypted here (TLS offload)" },
      { value: "http", label: "HTTP" },
      { value: "tls-passthrough", label: "TLS passthrough, by SNI" },
    ],
  },
  { key: "hostNames", label: "Host names, or any", type: "list", placeholder: "www.example.com" },
  { key: "certificate", label: "Certificate", type: "choice", none: "Automatic, by host name", options: certificates, show: https, with: certified },
  { key: "path", label: "Only below this path", placeholder: "Every path", show: reads },
  { key: "redirectHttp", label: "Redirect HTTP to HTTPS", type: "check", show: https },
  { key: "http3", label: "HTTP/3 (QUIC)", type: "check", show: https },
  { key: "routes", tab: "Routes", label: "Routes, the first match counts", type: "own", show: reads, edit: (v, set, config) => <Routes value={(v as Item[] | undefined) ?? []} onChange={set} config={config} /> },
  { key: "certificates", tab: "TLS", label: "More certificates (SNI)", type: "list", only: true, any: "None", options: certificates, show: https, with: certified },
  { key: "tls.minimum", tab: "TLS", label: "Oldest TLS version", type: "choice", none: "TLS 1.2", options: () => [{ value: "1.3", label: "TLS 1.3" }], show: https },
  { key: "tls.hstsDays", tab: "TLS", label: "HSTS in days", type: "number", placeholder: "Off", show: https },
  { key: "tls.hstsSubdomains", tab: "TLS", label: "HSTS for all subdomains", type: "check", show: (i) => https(i) && Boolean(i["tls.hstsDays"]) },
  { key: "tls.hstsPreload", tab: "TLS", label: "HSTS preload", type: "check", show: (i) => https(i) && Boolean(i["tls.hstsDays"]) },
  {
    key: "tls.clientCertificates",
    tab: "TLS",
    label: "Client certificates (mTLS)",
    type: "choice",
    none: "Not requested",
    options: () => [
      { value: "required", label: "Required" },
      { value: "optional", label: "Optional" },
    ],
    show: https,
  },
  { key: "tls.clientAuthorities", tab: "TLS", label: "Signed by", type: "list", only: true, any: "Choose an own authority", options: ownAuthorities, show: (i) => https(i) && Boolean(i["tls.clientCertificates"]), help: "Certificates > More authorities makes one for each device" },
  { key: "tls.clientAuthorityCertificates", tab: "TLS", label: "Or by other authorities", type: "file", placeholder: "-----BEGIN CERTIFICATE-----", show: (i) => https(i) && Boolean(i["tls.clientCertificates"]) },
  { key: "hostHeader", tab: "Headers", label: "Host header for the servers", placeholder: "As the client sent it", show: reads },
  { key: "securityHeaders", tab: "Headers", label: "Add security headers", type: "check", show: reads, help: "X-Content-Type-Options, X-Frame-Options and Referrer-Policy, where the server sends none" },
  { key: "requestHeaders", tab: "Headers", label: "Request headers", type: "items", fields: headerFields, show: reads, help: "Values can have {client}, {host}, {path}, {uri}, {scheme} and {certificate}" },
  { key: "responseHeaders", tab: "Headers", label: "Response headers", type: "items", fields: headerFields, show: reads },
  ...limitFields({ tab: "Access", show: reads }),
  {
    key: "visitorAddress.from",
    tab: "Access",
    label: "Real client address from",
    type: "choice",
    none: "The connection",
    options: () => [
      { value: "x-forwarded-for", label: "X-Forwarded-For" },
      { value: "x-real-ip", label: "X-Real-IP" },
      { value: "cf-connecting-ip", label: "CF-Connecting-IP (Cloudflare)" },
      { value: "true-client-ip", label: "True-Client-IP" },
      { value: "proxy-protocol", label: "PROXY protocol" },
    ],
  },
  { key: "visitorAddress.trusted", tab: "Access", label: "Trusted proxies", type: "list", only: true, any: "Choose address objects", options: addresses, show: (i) => Boolean(i["visitorAddress.from"]) },
  { key: "accounts", tab: "Access", label: "Basic authentication", type: "items", show: reads, fields: [{ key: "name", label: "User" }, { key: "password", label: "Password", type: "password" }] },
  { key: "compression", tab: "Performance", label: "Compress with gzip", type: "check", show: reads },
  { key: "cacheMegabytes", tab: "Performance", label: "Cache in MB", type: "number", placeholder: "Off", show: reads },
  { key: "cacheSeconds", tab: "Performance", label: "Keep at most, in seconds", type: "number", placeholder: "60", show: (i) => reads(i) && Boolean(i.cacheMegabytes) },
];
