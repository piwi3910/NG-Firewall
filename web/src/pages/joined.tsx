import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { client, take, useDraft } from "../api";
import { Words } from "../collection";
import type { components } from "../schema";
import { isJoined, isMember, serviceOf } from "../tunnels";
import { Cell, Notice, Panel, Table, Tag, bytes, when } from "../ui";

type Peer = components["schemas"]["VpnPeerStatus"];

/** Whether the other side of a tunnel is connected. */
export const PeerState = ({ of: s }: { of?: Peer }) => (
  <>
    {s ? <Tag tone={s.connected ? "good" : "plain"}>{s.connected ? "connected" : "not connected"}</Tag> : <Tag>not committed</Tag>}
    {s?.connected && s.postQuantum !== undefined && <p className="mt-1 text-xs text-soft">{s.postQuantum ? "Post-quantum key exchange" : "Classic key exchange"}</p>}
  </>
);

/** The heads of the cells of Traffic. */
export const peerHeads = (from: string) => ["Addresses", from, "Last seen", "Received", "Sent"];

export const Traffic = ({ of: s, networks }: { of?: Peer; networks?: unknown }) => (
  <>
    <Cell>
      <Words of={s?.addresses ?? networks} any="—" />
    </Cell>
    <Cell className="font-mono text-xs">{s?.endpoint ?? "—"}</Cell>
    <Cell>{s?.since ? when(s.since) : "—"}</Cell>
    <Cell className="whitespace-nowrap tabular-nums">{s ? bytes(s.rxBytes) : "—"}</Cell>
    <Cell className="whitespace-nowrap tabular-nums">{s ? bytes(s.txBytes) : "—"}</Cell>
  </>
);

/** What stands above the address of the other side. */
const from: Record<string, string> = { cloudflared: "Edge locations", ngrok: "Public URL" };

/** The networks and publishing services that this firewall is in, below the list of interfaces. */
export function JoinedPanels() {
  const joined = (useDraft().data?.config.interfaces ?? []).filter(isJoined);
  const live = useQuery({ queryKey: ["vpn"], queryFn: () => take(client.GET("/status/vpn")), refetchInterval: 5000, enabled: joined.length > 0 });
  return joined.map((i) => {
    const now = live.data?.find((s) => s.interface === i.name);
    const service = serviceOf(i, i.type);
    return (
      <div key={i.name} className="mt-4">
        <Panel title={`${service}: ${i.name}`}>
          <div className="space-y-3 px-4 py-4 empty:hidden">
            {now?.error && <Notice tone="warn">{now.error}</Notice>}
            {now?.loginUrl && (
              <a className="az-btn az-btn--primary" href={now.loginUrl} target="_blank" rel="noreferrer">
                <ExternalLink size={16} /> Sign in to {service}
              </a>
            )}
            {now?.nodeId && (
              <p className="text-sm text-soft">
                Node ID <Words of={[now.nodeId]} any="—" />
              </p>
            )}
            {now?.addresses && (
              <p className="text-sm text-soft">
                Addresses of this firewall <Words of={now.addresses} any="—" />
              </p>
            )}
          </div>
          <Table head={["Name", "State", ...peerHeads(from[i.type] ?? "Endpoint")]} empty={!now ? "Commit the draft to start it." : isMember(i) ? "No other devices yet." : "Not connected yet."}>
            {(now?.peers ?? []).map((p) => (
              <tr key={p.name}>
                <Cell className="font-medium">{p.name}</Cell>
                <Cell>
                  <PeerState of={p} />
                </Cell>
                <Traffic of={p} />
              </tr>
            ))}
          </Table>
        </Panel>
      </div>
    );
  });
}
