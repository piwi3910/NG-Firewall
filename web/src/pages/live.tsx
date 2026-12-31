import { useQuery } from "@tanstack/react-query";
import { client, take } from "../api";
import { Cell, Notice, Panel, Table, Tag } from "../ui";
import { live as onFirewall } from "../scope";

export const mono = (v: unknown) => (v === undefined || v === "" ? "—" : <span className="font-mono">{String(v)}</span>);

/** The routes the firewall uses now, from all sources. */
export function LiveRoutes() {
  const live = useQuery({ queryKey: ["routes"], queryFn: () => take(client.GET("/status/routes")), refetchInterval: 10000, enabled: onFirewall });
  if (!onFirewall) return null;
  const routes = live.data?.routes ?? [];
  return (
    <div className="mt-6">
      <Panel title="Routes in force">
        {live.error && <Notice tone="bad">{live.error.message}</Notice>}
        <Table head={["Destination", "Next router", "Interface", "From", "Metric", "Table"]} empty={live.isPending ? "Loading…" : "No routes."}>
          {routes.map((r, i) => (
            <tr key={i}>
              <Cell>{mono(r.destination)}</Cell>
              <Cell>
                {r.hops.map((h, j) => (
                  <div key={j}>{mono(h.gateway)}</div>
                ))}
              </Cell>
              <Cell>
                {r.hops.map((h, j) => (
                  <div key={j}>
                    {mono(h.interface)} {!h.active && <Tag tone="bad">down</Tag>}
                  </div>
                ))}
              </Cell>
              <Cell>{r.protocol}</Cell>
              <Cell>{r.metric ?? "—"}</Cell>
              <Cell>{r.table}</Cell>
            </tr>
          ))}
        </Table>
        {live.data && live.data.total > routes.length && <p className="px-5 py-4 text-sm text-soft">{(live.data.total - routes.length).toLocaleString()} more routes are not shown.</p>}
      </Panel>
    </div>
  );
}
