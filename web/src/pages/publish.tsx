import { useQuery } from "@tanstack/react-query";
import { client, take } from "../api";
import { CollectionPage, type Column, Words } from "../collection";
import type { Field, Item } from "../form";
import { bytes, Tag } from "../ui";
import { names } from "./collections";
import { applications, exceptionFields } from "./webfirewall";
import { certificates, fixedObjects } from "../objects";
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
