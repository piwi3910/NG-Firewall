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
      <PageHead title="Modules" about="Each is turned on by its own page, and uses nothing while it is off." />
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
  label: "Environment variables",
  type: "items",
  help: "Values are stored as secrets",
  fields: [
    { key: "name", label: "Name" },
    { key: "value", label: "Value", type: "password" },
  ],
};

// What the files for Docker Compose and Kubernetes can say, and few others need.
const command: Field = { key: "command", label: "Command", type: "list", help: "Program to start, with its first arguments, one on each line, such as `/bin/sh` and `-c`. It overrides the entrypoint of the image. Empty: the entrypoint of the image" };
const workingDirectory: Field = { key: "workingDirectory", label: "Working directory", placeholder: "As the image says", help: "Absolute path in which the program starts, such as `/app`. Empty: WORKDIR of the image" };
const group: Field = { key: "group", label: "Group ID (GID)", type: "number", placeholder: "As the image says", help: "Primary group of the process, 0 to 65535. Empty: the group of the image. The pod has a user namespace, so 0 has no rights on the firewall" };
const readOnly: Field = { key: "readOnly", label: "Read-only root file system", type: "check", help: "Mounts the file system of the image read-only. Only the persistent and shared volumes stay writable. Off by default" };
const files: Field = {
  key: "files",
  label: "Config files",
  type: "items",
  help: "Files mounted read-only into the container, such as `/etc/nginx/nginx.conf`. Up to 1 MB each. The content is stored as a secret and is never shown again. A file that begins with #! is executable. A change restarts the pod",
  fields: [
    { key: "path", label: "Mount path", placeholder: "/etc/nginx/nginx.conf" },
    { key: "text", label: "Content", type: "file" },
  ],
};
const sharedDirectories: Field = {
  key: "sharedDirectories",
  label: "Shared volumes",
  type: "items",
  help: "Persistent volumes that several containers of this pod mount. The same name is the same volume. Subpath mounts only a directory in it, such as `uploads`. The data stays on this firewall when the pod is replaced",
  fields: [
    { key: "path", label: "Mount path", placeholder: "/data" },
    { key: "name", label: "Name", placeholder: "data" },
    { key: "directory", label: "Subpath" },
    { key: "readOnly", label: "Read-only", type: "check" },
  ],
};
const hosts: Field = {
  key: "hosts",
  label: "Host aliases",
  type: "items",
  more: true,
  help: "Entries in /etc/hosts of this pod: a hostname such as `db` and its IPv4 address or address object. Other devices do not resolve them",
  fields: [
    { key: "name", label: "Hostname", placeholder: "db" },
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
      about="Your own programs. Each is a device with its own address, in the zone of its bridge."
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
        { head: "Network", cell: text("interface") },
        { head: "Memory", live: true, cell: (i) => <span className="tabular-nums">{memory(find(i.name)?.memoryBytes)}</span> },
        { head: "CPU", live: true, cell: (i) => <span className="tabular-nums">{cpu(find(i.name)?.cpuPercent)}</span> },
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
        { key: "hostPart", label: "IPv6 interface ID", placeholder: "::10", help: "The beginning is the IPv6 network of the bridge. Empty means an address of its own choice" },
        environment,
        { key: "volumes", label: "Persistent volumes", type: "list", placeholder: "/data", help: "Where the program stores its data. It stays on this firewall when the container is replaced" },
        { key: "arguments", label: "Command arguments", type: "list", help: "Only when the instructions of the image ask for them" },
        { key: "user", label: "User ID (UID)", type: "number", placeholder: "What the image says", help: "Only when the program may not write to its directories. 0 is root in the container, and nobody special on the firewall" },
        { key: "waitFor", label: "Depends on", placeholder: "192.168.50.11:5432", help: "Address and port of a database that has to answer first. For one that runs together with this container, 127.0.0.1 and its port" },
        { key: "memoryMb", label: "Memory limit (MB)", type: "number", placeholder: "Unlimited" },
        {
          key: "companions",
          label: "Sidecar containers",
          type: "items",
          more: true,
          help: "More containers in the same pod, such as the database of an app. They share its address and reach each other at 127.0.0.1",
          fresh: { name: "", image: "" },
          entry: "companion",
          fields: [
            { key: "name", label: "Name", placeholder: "db" },
            { key: "image", label: "Image", placeholder: "docker.io/library/mongo:8.0.40" },
            { key: "memoryMb", label: "Memory limit (MB)", type: "number", placeholder: "Unlimited" },
            { key: "user", label: "User ID (UID)", type: "number", placeholder: "As the image says" },
            { key: "volumes", label: "Persistent volumes", type: "list", placeholder: "/data/db" },
            { key: "arguments", label: "Command arguments", type: "list" },
            { key: "once", label: "Init container", type: "check", help: "Runs to completion before the following sidecar containers and the main container start, such as a database migration. Off: it keeps running" },
            ...rare,
            environment,
          ],
        },
        ...rare.map((f) => ({ ...f, more: true })),
        hosts,
        { ...disabledField, label: "Disabled (scaled to 0)" },
      ]}
    >
      {onFirewall && <KubernetesFile />}
    </CollectionPage>
  );
}
