import { Fragment, useState } from "react";
import { useDraft, useEdit, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import { choices, type Item } from "../form";
import { doubles, serviceOptions, traffic, useServices } from "../services";
import { Button, Cell, Notice, Panel, Table } from "../ui";
import { descriptionField, nameColumn, nameField } from "./collections";

const withPorts = (i: Item) => i.protocol === "tcp" || i.protocol === "udp";

export function Services() {
  const draft = useDraft();
  const known = useServices();
  const edit = useEdit();
  const { operate } = useRights();
  const [search, setSearch] = useState("");
  const words = search.trim().toLowerCase();
  const all = known.data?.services ?? [];
  const same = draft.data ? doubles(draft.data.config, all) : [];
  const own = new Set(draft.data?.config.services.filter((s) => !same.includes(s)).map((s) => s.name));
  const found = (known.data?.categories ?? []).map((c) => ({
    ...c,
    of: all.filter((s) => !s.partOf && s.category === c.name && `${s.name} ${s.title} ${c.title} ${traffic(s, all)}`.toLowerCase().includes(words)),
  }));
  return (
    <CollectionPage
      name="services"
      noun="service"
      title="Services"
      about="Named protocols and ports for policies, NAT and routes. The firewall knows the usual ones, and you can add your own."
      empty="No services of your own. The firewall already knows the ones below."
      fresh={() => ({ name: "", protocol: "tcp" })}
      columns={[
        nameColumn,
        { head: "Protocol", cell: (i) => String(i.protocol) },
        { head: "Ports or members", cell: (i) => <Words of={i.protocol === "group" ? i.members : i.ports} any={withPorts(i) ? "all ports" : ""} /> },
      ]}
      fields={[
        nameField,
        descriptionField,
        { key: "protocol", label: "Protocol", type: "choice", options: choices("tcp", "udp", "icmp", "esp", "ah", "gre", "group") },
        { key: "ports", label: "Ports", type: "list", placeholder: "443 or 8000-8100", help: "Empty means all ports", show: withPorts },
        { key: "members", label: "Members", type: "list", only: true, options: serviceOptions, show: (i) => i.protocol === "group" },
      ]}
    >
      {operate && same.length > 0 && (
        <div className="mt-4">
          <Notice tone="info">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span>
                {same.length === 1 ? `${same[0]!.name} is` : `${same.length} of these are`} the same as what the firewall knows by itself. You can remove {same.length === 1 ? "it" : "them"} here, and everything that uses {same.length === 1 ? "it" : "them"} goes on working.
              </span>
              <Button
                disabled={edit.isPending}
                onClick={() =>
                  edit.mutate((c) => {
                    const names = doubles(c, all).map((s) => s.name);
                    c.services = c.services.filter((s) => !names.includes(s.name));
                  })
                }
              >
                Remove {same.length === 1 ? "it" : "them"}
              </Button>
            </div>
          </Notice>
        </div>
      )}
      <div className="mt-10 mb-4">
        <h2 className="text-lg font-semibold">Known services</h2>
        <p className="mt-1 max-w-2xl text-sm text-soft">Ready to use in every menu. To change one, add a service of your own with the same name.</p>
      </div>
      <input aria-label="Search known services" type="search" className="field mb-4" placeholder="Search by name, use or port" value={search} onChange={(e) => setSearch(e.target.value)} />
      <Panel>
        <Table filtered head={["Service", "Name in policies", "Protocol and ports"]} empty={known.isPending ? "Loading…" : (known.error?.message ?? "Nothing matches.")}>
          {found
            .filter((c) => c.of.length)
            .map((c) => (
              <Fragment key={c.name}>
                <tr>
                  <td colSpan={3} className="bg-raised py-2! font-medium text-ink">
                    {c.title}
                  </td>
                </tr>
                {c.of.map((s) => (
                  <tr key={s.name}>
                    <Cell>
                      {s.title}
                      {own.has(s.name) && <p className="text-xs text-soft">Yours takes its place</p>}
                    </Cell>
                    <Cell className="font-mono text-xs">{s.name}</Cell>
                    <Cell className="font-mono text-xs">{traffic(s, all)}</Cell>
                  </tr>
                ))}
              </Fragment>
            ))}
        </Table>
      </Panel>
    </CollectionPage>
  );
}
