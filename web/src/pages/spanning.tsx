import { useQuery } from "@tanstack/react-query";
import { client, take, useDraft } from "../api";
import type { Field, Item } from "../form";
import { ports } from "../objects";
import type { components } from "../schema";
import { texts } from "../texts/spanning";
import { Cell, Notice, Panel, Table, Tag, when } from "../ui";

type Port = components["schemas"]["SpanningTreePort"];
type Tree = components["schemas"]["SpanningTreeStatus"];

const isBridge = (i: Item) => i.type === "bridge";
const members = (i: Item) => (i.members as string[] | undefined) ?? [];
const guarded = (i: Item) => isBridge(i) && ["rstp", "stp"].includes(String(i["spanningTree.protocol"])) && members(i).length > 0;
const ofMembers: Field["options"] = (c, i) => ports(c, c.interfaces.filter((x) => members(i).includes(x.name)));

/** The settings of a bridge against loops. */
export const spanningFields: Field[] = [
  {
    key: "spanningTree.protocol",
    label: "Spanning tree protocol",
    type: "choice",
    show: isBridge,
    options: () => [
      { value: "rstp", label: "RSTP (802.1w)" },
      { value: "stp", label: "STP (802.1D)" },
      { value: "off", label: "Off" },
    ],
    none: "Automatic",
    help: texts.protocol,
  },
  { key: "spanningTree.edgePorts", label: "Edge ports", type: "list", only: true, options: ofMembers, show: guarded, help: texts.edgePorts },
  { key: "spanningTree.bpduGuard", label: "BPDU guard", type: "list", only: true, options: ofMembers, show: guarded, help: texts.bpduGuard },
  { key: "spanningTree.rootGuard", label: "Root guard", type: "list", only: true, options: ofMembers, show: guarded, help: texts.rootGuard, more: true },
  { key: "spanningTree.priority", label: "Bridge priority", type: "choice", number: true, options: () => Array.from({ length: 16 }, (_, n) => ({ value: String(n * 4096) })), none: "61440", show: guarded, help: texts.priority, more: true },
];

/** The settings without ports that are no members any more, or nothing where they do not belong. */
export const spanningOut = (i: Item) => {
  const t = i.spanningTree as components["schemas"]["SpanningTree"] | undefined;
  if (!t || !isBridge(i)) return undefined;
  const only = (l?: string[]) => {
    const left = l?.filter((m) => members(i).includes(m));
    return left?.length ? left : undefined;
  };
  const out = { ...t, edgePorts: only(t.edgePorts), bpduGuard: only(t.bpduGuard), rootGuard: only(t.rootGuard) };
  return Object.values(out).some((v) => v !== undefined) ? out : undefined;
};

const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const tone = (p: Port) => (p.state === "guarded" ? "bad" : p.state === "forwarding" ? "good" : p.state === "disabled" ? "plain" : "warn");
const neighbor = (p: Port) => (p.edge ? "Edge port" : p.neighbor?.toUpperCase() ?? "—");
const bridgeWords = (b: Tree) => (b.root ? "This firewall" : (b.rootId ?? "—"));

/** How the bridges are free of loops, below the list of interfaces. */
export function SpanningTree() {
  const any = (useDraft().data?.config.interfaces ?? []).some((i) => i.type === "bridge");
  const { data = [] } = useQuery({ queryKey: ["spanning-tree"], queryFn: () => take(client.GET("/status/spanning-tree")), refetchInterval: 5000, enabled: any });
  if (!data.length) return null;
  return (
    <div className="mt-4">
      <Panel title="Spanning tree" about={texts.about}>
        {data.some((b) => b.error) && (
          <div className="space-y-3 px-4 py-4">
            {data.map((b) => b.error && <Notice key={b.bridge} tone="warn">{b.bridge}: {b.error}</Notice>)}
          </div>
        )}
        <Table head={["Bridge", "Protocol", "Root bridge", "Root port", "Root path cost", "Topology changes", "Last change"]} empty="">
          {data.map((b) => (
            <tr key={b.bridge}>
              <Cell className="font-mono">{b.bridge}</Cell>
              <Cell>{b.protocol.toUpperCase()}</Cell>
              <Cell className={b.root ? "" : "font-mono"}>{bridgeWords(b)}</Cell>
              <Cell className="font-mono">{b.rootPort ?? "—"}</Cell>
              <Cell className="tabular-nums">{b.root ? "—" : (b.rootCost ?? "—")}</Cell>
              <Cell className="tabular-nums">{b.topologyChanges ?? "—"}</Cell>
              <Cell>{b.lastChange ? `${when(b.lastChange)}${b.lastChangePort ? ` from ${b.lastChangePort}` : ""}` : "—"}</Cell>
            </tr>
          ))}
        </Table>
        <Table head={["Port", "Bridge", "Role", "State", "Path cost", "Neighbor", "Designated bridge", "BPDUs received", "BPDUs sent"]} empty="No ports.">
          {data.flatMap((b) =>
            b.ports.map((p) => (
              <tr key={`${b.bridge} ${p.name}`}>
                <Cell className="font-mono">{p.name}</Cell>
                <Cell className="font-mono">{b.bridge}</Cell>
                <Cell>{capital(p.role)}</Cell>
                <Cell>
                  <Tag tone={tone(p)}>{p.state === "guarded" ? "Shut down by BPDU guard" : capital(p.state)}</Tag>
                  {p.until && <p className="mt-1 text-xs text-soft">until {when(p.until)}</p>}
                </Cell>
                <Cell className="tabular-nums">{p.cost ?? "—"}</Cell>
                <Cell>{p.role === "disabled" ? "—" : neighbor(p)}</Cell>
                <Cell className="font-mono text-xs">{p.designatedBridge ?? "—"}</Cell>
                <Cell className="tabular-nums">{p.bpdusReceived ?? "—"}</Cell>
                <Cell className="tabular-nums">{p.bpdusSent ?? "—"}</Cell>
              </tr>
            )),
          )}
        </Table>
      </Panel>
    </div>
  );
}
