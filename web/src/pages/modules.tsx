import { useQuery } from "@tanstack/react-query";
import { client, type ModuleState, take } from "../api";
import { making } from "../making";
import { CollectionPage } from "../collection";
import { bytes, Cell, Notice, PageHead, Panel, Table, Tag } from "../ui";
import { descriptionField, disabledField, nameColumn, nameField, text } from "./collections";
import { fixedObjects } from "../objects";
import { live as onFirewall } from "../scope";

const tones = { off: "plain", starting: "warn", running: "good", fault: "bad" } as const;

export function State({ state, message }: { state: ModuleState; message?: string }) {
  return (
    <>
      <Tag tone={tones[state]}>{state}</Tag>
      {message && <p className={`mt-1 max-w-xs text-xs break-words ${state === "fault" ? "text-bad" : "text-soft"}`}>{message}</p>}
    </>
  );
}

const names: Record<string, string> = { platform: "Kubernetes", ips: "Intrusion prevention", "dns-filter": "DNS filtering" };
const memory = (n?: number) => (n === undefined ? "—" : bytes(n));
const cpu = (n?: number) => (n === undefined ? "—" : `${n.toFixed(1)} %`);

export function Modules() {
  const live = useQuery({ queryKey: ["modules"], queryFn: () => take(client.GET("/status/modules")), refetchInterval: 5000, enabled: onFirewall });
  return (
    <>
      <PageHead title="Modules" about="Optional features. A module starts when the configuration needs it, and uses no memory or processor time while it is off." />
      {live.error && <Notice tone="bad">{live.error.message}</Notice>}
      <Panel>
        <Table head={["Module", "State", "Version", "Memory", "Processor"]} empty="Loading…">
          {(live.data ?? []).map((m) => (
            <tr key={m.name}>
              <Cell>
                <span className="font-medium">{names[m.name] ?? m.name}</span>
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
      fresh={() => ({ name: "", image: "", interface: "", address: "" })}
      columns={[
        nameColumn,
        {
          head: "State", live: true,
          cell: (i) => {
            const s = find(i.name);
            return s ? <State state={s.state} message={s.message} /> : <span className="text-soft">not committed</span>;
          },
        },
        { head: "Image", cell: (i) => <span className="inline-block min-w-44 font-mono text-xs break-all">{String(i.image).split("@")[0]}</span> },
        { head: "Address", cell: (i) => (i.address ? <Tag mono>{String(i.address)}</Tag> : null) },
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
          options: making((c) => c.interfaces.filter((i) => i.type === "bridge" && i.mode === "static").map((i) => ({ value: i.name })), { kind: "interfaces", with: { type: "bridge", mode: "static" } }),
          help: "A bridge with a fixed address. One without members keeps containers apart from your other devices",
        },
        { key: "address", label: "Address", options: fixedObjects, placeholder: "192.168.50.10", help: "A free address in the network of the bridge" },
        { key: "hostPart", label: "End of IPv6 address", placeholder: "::10", help: "The beginning is the IPv6 network of the bridge. Empty means an address of its own choice" },
        {
          key: "environment",
          label: "Settings",
          type: "items",
          help: "Environment variables of the program. The values are kept secret",
          fields: [
            { key: "name", label: "Name" },
            { key: "value", label: "Value", type: "password" },
          ],
        },
        { key: "volumes", label: "Directories to keep", type: "list", placeholder: "/data", help: "Where the program stores its data. It stays on this firewall when the container is replaced" },
        { key: "arguments", label: "Arguments", type: "list", help: "Only when the instructions of the image ask for them" },
        { key: "user", label: "Run as user number", type: "number", placeholder: "What the image says", help: "Only when the program may not write to its directories. 0 is root in the container, and nobody special on the firewall" },
        { key: "waitFor", label: "Wait for", placeholder: "192.168.50.11:5432", help: "Address and port of a database that has to answer first" },
        { key: "memoryMb", label: "Most memory (MB)", type: "number", placeholder: "No limit" },
        { ...disabledField, label: "Stop without deleting" },
      ]}
    />
  );
}
