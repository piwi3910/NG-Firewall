import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { client, take } from "../api";
import type { Field } from "../form";
import { making } from "../making";
import type { components } from "../schema";
import { CollectionPage } from "../collection";
import { KubernetesFile } from "./kubernetes";
import { moduleNames, State } from "../feature";
import { bytes, Cell, Notice, PageHead, Panel, Table } from "../ui";
import { addressAsIp, addressColumn, descriptionField, disabledField, nameColumn, nameField, text } from "./collections";
import { ofInterface } from "../networks";
import { fixedObjects, ports } from "../objects";
import { live as onFirewall } from "../scope";

// Where each is turned on.
const pages: Record<string, string> = { platform: "/catalog", ips: "/ips", antivirus: "/antivirus", "dns-filter": "/dns-filtering", "ai-gateway": "/ai", backup: "/workload-backup" };
const memory = (n?: number) => (n === undefined ? "—" : bytes(n));
const cpu = (n?: number) => (n === undefined ? "—" : `${n.toFixed(1)} %`);

export function Modules() {
  const live = useQuery({ queryKey: ["modules"], queryFn: () => take(client.GET("/status/modules")), refetchInterval: 5000, enabled: onFirewall });
  return (
    <>
      <PageHead title="Modules" about="Optional features. A module starts when the configuration needs it, and uses no memory or processor time while it is off. Its own page turns it on." />
      {live.error && <Notice tone="bad">{live.error.message}</Notice>}
      <Panel>
        <Table head={["Module", "State", "Version", "Memory", "Processor"]} empty="Loading…">
          {(live.data ?? []).map((m) => (
            <tr key={m.name}>
              <Cell>
                {pages[m.name] ? <Link to={pages[m.name]!} className="font-medium">{moduleNames[m.name]}</Link> : <span className="font-medium">{m.name}</span>}
                <p className="text-xs text-soft">{m.description}</p>
              </Cell>
              <Cell>
                <State state={m.state} message={m.message} />
              </Cell>
              <Cell className="font-mono text-xs">{m.version ?? "—"}</Cell>
              <Cell className="tabular-nums">{m.state === "off" ? "none" : memory(m.memoryBytes)}</Cell>
              <Cell className="tabular-nums">{m.state === "off" ? "none" : cpu(m.cpuPercent)}</Cell>
            </tr>
          ))}
        </Table>
      </Panel>
    </>
  );
}

type Companion = components["schemas"]["ContainerCompanion"];

const environment: Field = {
  key: "environment",
  label: "Settings",
  type: "items",
  help: "Environment variables of the program. The values are kept secret",
  fields: [
    { key: "name", label: "Name" },
    { key: "value", label: "Value", type: "password" },
  ],
};

// What the files for Docker Compose and Kubernetes can say, and few others need.
const command: Field = { key: "command", label: "Command", type: "list", help: "Program to start, in place of the one that the image names" };
const workingDirectory: Field = { key: "workingDirectory", label: "Working directory", placeholder: "As the image says" };
const group: Field = { key: "group", label: "Run as group", type: "number", placeholder: "As the image says" };
const readOnly: Field = { key: "readOnly", label: "Read-only root file system", type: "check", help: "The program can only write to its volumes" };
const files: Field = {
  key: "files",
  label: "Files",
  type: "items",
  help: "Configuration files of the program. Their text is kept secret",
  fields: [
    { key: "path", label: "Path", placeholder: "/etc/nginx/nginx.conf" },
    { key: "text", label: "Text", type: "file" },
  ],
};
const sharedDirectories: Field = {
  key: "sharedDirectories",
  label: "Shared volumes",
  type: "items",
  help: "Kept on this firewall. Containers of this pod that use the same name share the files",
  fields: [
    { key: "path", label: "Path", placeholder: "/data" },
    { key: "name", label: "Name", placeholder: "data" },
    { key: "directory", label: "Directory in it", placeholder: "All of it" },
    { key: "readOnly", label: "Read-only", type: "check" },
  ],
};
const hosts: Field = {
  key: "hosts",
  label: "Host aliases",
  type: "items",
  more: true,
  help: "Names that only this pod resolves, such as that of a database in another container",
  fields: [
    { key: "name", label: "Name", placeholder: "db" },
    { key: "address", label: "Address", options: fixedObjects, placeholder: "192.168.50.11" },
  ],
};
const rare = [command, workingDirectory, group, readOnly, files, sharedDirectories];

export function Containers() {
  const live = useQuery({ queryKey: ["containers"], queryFn: () => take(client.GET("/status/containers")), refetchInterval: 5000, enabled: onFirewall });
  const find = (name: unknown) => live.data?.find((x) => x.name === name);
  return (
    <CollectionPage
      name="containers"
      noun="container"
      title="Containers"
      about="Your own programs, such as one that is not in the app catalogue. Each is a device with its own address, and the zone of its bridge decides what it may do."
      empty="No containers yet. Kubernetes stays off until a container or module needs it."
      fresh={() => ({ name: "", image: "", interface: "", address: "auto" })}
      convert={addressAsIp}
      columns={[
        nameColumn,
        {
          head: "State", live: true,
          cell: (i) => {
            const s = find(i.name);
            return s ? <State state={s.state} message={s.message} /> : <span className="text-soft">not committed</span>;
          },
        },
        {
          head: "Image",
          cell: (i) => (
            <div className="min-w-44 space-y-1 font-mono text-xs break-all">
              <p>{String(i.image).split("@")[0]}</p>
              {((i.companions as Companion[] | undefined) ?? []).map((c) => (
                <p key={c.name} className="text-soft">
                  {c.name}: {c.image.split("@")[0]}
                </p>
              ))}
            </div>
          ),
        },
        addressColumn,
        { head: "On", cell: text("interface") },
        { head: "Memory", live: true, cell: (i) => <span className="tabular-nums">{memory(find(i.name)?.memoryBytes)}</span> },
        { head: "Processor", live: true, cell: (i) => <span className="tabular-nums">{cpu(find(i.name)?.cpuPercent)}</span> },
      ]}
      fields={[
        { ...nameField, help: "Small letters, digits and dashes" },
        descriptionField,
        { key: "image", label: "Image", placeholder: "docker.io/library/nginx:1.29", help: "Name the version, so that it only changes when you say so" },
        {
          key: "interface",
          label: "Bridge",
          type: "choice",
          options: making((c) => ports(c, c.interfaces.filter((i) => i.type === "bridge" && i.mode === "static")), { kind: "interfaces", with: { type: "bridge", mode: "static" } }),
          help: "A bridge with a fixed address. One without members keeps containers apart from your other devices",
        },
        { key: "address", label: "Address", net: { from: ofInterface, free: true, only: "ipv4" }, options: fixedObjects, placeholder: "192.168.50.10", help: "auto takes a free one in the network of the bridge. Policies for the container follow when you change it" },
        { key: "hostPart", label: "End of IPv6 address", placeholder: "::10", help: "The beginning is the IPv6 network of the bridge. Empty means an address of its own choice" },
        environment,
        { key: "volumes", label: "Directories to keep", type: "list", placeholder: "/data", help: "Where the program stores its data. It stays on this firewall when the container is replaced" },
        { key: "arguments", label: "Arguments", type: "list", help: "Only when the instructions of the image ask for them" },
        { key: "user", label: "Run as user number", type: "number", placeholder: "What the image says", help: "Only when the program may not write to its directories. 0 is root in the container, and nobody special on the firewall" },
        { key: "waitFor", label: "Wait for", placeholder: "192.168.50.11:5432", help: "Address and port of a database that has to answer first. For one that runs together with this container, 127.0.0.1 and its port" },
        { key: "memoryMb", label: "Most memory (MB)", type: "number", placeholder: "No limit" },
        {
          key: "companions",
          label: "Runs together with",
          type: "items",
          more: true,
          help: "More containers in the same pod, such as the database of an app. They share its address and reach each other at 127.0.0.1",
          fresh: { name: "", image: "" },
          entry: "companion",
          fields: [
            { key: "name", label: "Name", placeholder: "db" },
            { key: "image", label: "Image", placeholder: "docker.io/library/mongo:8.0.40" },
            { key: "memoryMb", label: "Most memory (MB)", type: "number", placeholder: "No limit" },
            { key: "user", label: "Run as user", type: "number", placeholder: "As the image says" },
            { key: "volumes", label: "Directories to keep", type: "list", placeholder: "/data/db" },
            { key: "arguments", label: "Arguments", type: "list" },
            { key: "once", label: "Init container", type: "check", help: "Runs to its end before the ones after it start" },
            ...rare,
            environment,
          ],
        },
        ...rare.map((f) => ({ ...f, more: true })),
        hosts,
        { ...disabledField, label: "Stop without deleting" },
      ]}
    >
      {onFirewall && <KubernetesFile />}
    </CollectionPage>
  );
}
