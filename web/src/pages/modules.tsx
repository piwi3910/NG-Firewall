import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { client, take } from "../api";
import type { Field } from "../form";
import { making } from "../making";
import type { components } from "../schema";
import { CollectionPage } from "../collection";
import { Orphaned } from "../data";
import { KubernetesFile } from "./kubernetes";
import { moduleNames, State } from "../feature";
import { bytes, Cell, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { addressAsIp, addressColumn, descriptionField, disabledField, nameColumn, nameField } from "./collections";
import { containerDevices } from "./hostdevices";
import { ofInterface } from "../networks";
import { fixedObjects, ports } from "../objects";
import { live as onFirewall } from "../scope";
import { disksField } from "../storage";
import { texts } from "../texts/modules";

// Where each is turned on.
const pages: Record<string, string> = { platform: "/catalog", ips: "/ips", antivirus: "/antivirus", "dns-filter": "/dns-filtering", "ai-gateway": "/ai", backup: "/workload-backup" };
const memory = (n?: number) => (n === undefined ? "—" : bytes(n));
const cpu = (n?: number) => (n === undefined ? "—" : `${n.toFixed(1)} %`);

export function Modules() {
  const live = useQuery({ queryKey: ["modules"], queryFn: () => take(client.GET("/status/modules")), refetchInterval: 5000, enabled: onFirewall });
  return (
    <>
      <PageHead title="Modules" about={texts.modules} />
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

type Function_ = components["schemas"]["ContainerVirtualFunction"];
type Companion = components["schemas"]["ContainerCompanion"];

const environment: Field = {
  key: "environment",
  label: "Environment variables",
  type: "items",
  help: texts.environment,
  fields: [
    { key: "name", label: "Name" },
    { key: "value", label: "Value", type: "password" },
  ],
};

// What the files for Docker Compose and Kubernetes can say, and few others need.
const command: Field = { key: "command", label: "Command", type: "list", help: texts.command };
const workingDirectory: Field = { key: "workingDirectory", label: "Working directory", placeholder: "As the image says", help: texts.workingDirectory };
const group: Field = { key: "group", label: "Group ID (GID)", type: "number", placeholder: "As the image says", help: texts.group };
const readOnly: Field = { key: "readOnly", label: "Read-only root file system", type: "check", help: texts.readOnly };
const files: Field = {
  key: "files",
  label: "Config files",
  type: "items",
  help: texts.files,
  fields: [
    { key: "path", label: "Mount path", placeholder: "/etc/nginx/nginx.conf" },
    { key: "text", label: "Content", type: "file" },
  ],
};
const sharedDirectories: Field = {
  key: "sharedDirectories",
  label: "Shared volumes",
  type: "items",
  of: "containers.sharedDirectories",
  help: texts.sharedDirectories,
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
  of: "containers.hosts",
  more: true,
  help: texts.hosts,
  fields: [
    { key: "name", label: "Hostname", placeholder: "db" },
    { key: "address", label: "Address", options: fixedObjects, placeholder: "192.168.50.11" },
  ],
};
const virtualFunctions: Field = {
  key: "virtualFunctions",
  label: "Network adapters with SR-IOV",
  type: "items",
  of: "containers.virtualFunctions",
  more: true,
  help: texts.virtualFunctions,
  fields: [
    { key: "name", label: "Name", placeholder: "lan", help: texts.functionName },
    { key: "interface", label: "Port", type: "choice", options: (c) => ports(c, c.interfaces.filter((i) => i.type === "ethernet" && (i.virtualFunctions ?? 0) > 0)), help: texts.functionPort },
    { key: "vlan", label: "VLAN ID", type: "number", placeholder: "Untagged", help: texts.functionVlan },
    { key: "address", label: "Address", placeholder: "192.168.10.20/24", help: texts.functionAddress },
    { key: "gateway", label: "Default gateway", placeholder: "The firewall", help: texts.functionGateway },
  ],
  below: (i) => ((i.virtualFunctions as unknown[] | undefined)?.length ? <div className="mt-2"><Notice tone="warn">Traffic of these adapters bypasses the policies, inspection and logs of the firewall.</Notice></div> : null),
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
      about={texts.containers}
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
        {
          head: "Network",
          cell: (i) => (
            <div className="space-y-1">
              <p>{String(i.interface ?? "")}</p>
              {((i.virtualFunctions as Function_[] | undefined) ?? []).map((f) => (
                <p key={f.name}><Tag tone="warn">{f.name}: SR-IOV at {f.interface}{f.vlan ? `, VLAN ${f.vlan}` : ""}, bypasses the firewall</Tag></p>
              ))}
            </div>
          ),
        },
        { head: "Memory", live: true, cell: (i) => <span className="tabular-nums">{memory(find(i.name)?.memoryBytes)}</span> },
        { head: "CPU", live: true, cell: (i) => <span className="tabular-nums">{cpu(find(i.name)?.cpuPercent)}</span> },
      ]}
      fields={[
        { ...nameField, help: texts.name },
        descriptionField,
        { key: "image", label: "Image", placeholder: "docker.io/library/nginx:1.29", help: texts.image },
        {
          key: "interface",
          label: "Bridge",
          type: "choice",
          options: making((c) => ports(c, c.interfaces.filter((i) => i.type === "bridge" && i.mode === "static")), { kind: "interfaces", with: { type: "bridge", mode: "static" } }),
          help: texts.interface,
        },
        { key: "address", label: "Address", net: { from: ofInterface, free: true, only: "ipv4" }, options: fixedObjects, placeholder: "192.168.50.10", help: texts.address },
        { key: "hostPart", label: "IPv6 interface ID", placeholder: "::10", help: texts.hostPart },
        environment,
        { key: "volumes", label: "Persistent volumes", type: "list", placeholder: "/data", help: texts.volumes },
        disksField,
        { key: "arguments", label: "Command arguments", type: "list", help: texts.arguments },
        { key: "user", label: "User ID (UID)", type: "number", placeholder: "What the image says", help: texts.user },
        { key: "waitFor", label: "Depends on", placeholder: "192.168.50.11:5432", help: texts.waitFor },
        { key: "memoryMb", label: "Memory limit (MB)", type: "number", placeholder: "Half of the memory", help: texts.memoryMb },
        containerDevices,
        {
          key: "companions",
          label: "Sidecar containers",
          type: "items",
          more: true,
          help: texts.companions,
          fresh: { name: "", image: "" },
          of: "containers.companions",
          fields: [
            { key: "name", label: "Name", placeholder: "db", help: texts.companionName },
            { key: "image", label: "Image", placeholder: "docker.io/library/mongo:8.0.40", help: texts.image },
            { key: "memoryMb", label: "Memory limit (MB)", type: "number", placeholder: "Half of the memory", help: texts.memoryMb },
            { key: "user", label: "User ID (UID)", type: "number", placeholder: "As the image says", help: texts.user },
            { key: "volumes", label: "Persistent volumes", type: "list", placeholder: "/data/db", help: texts.volumes },
            disksField,
            { key: "arguments", label: "Command arguments", type: "list", help: texts.arguments },
            { key: "once", label: "Init container", type: "check", help: texts.once },
            ...rare,
            containerDevices,
            environment,
          ],
        },
        ...rare.map((f) => ({ ...f, more: true })),
        virtualFunctions,
        hosts,
        { ...disabledField, label: "Disabled (scaled to 0)", help: texts.disabled },
      ]}
    >
      {onFirewall && <KubernetesFile />}
      <div className="mt-6">
        <Orphaned />
      </div>
    </CollectionPage>
  );
}
