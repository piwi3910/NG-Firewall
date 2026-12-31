import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { client, type Config, take, useDraft } from "../api";
import { CollectionPage, Words } from "../collection";
import type { Field } from "../form";
import { scope } from "../scope";
import { Cell, Panel, Table } from "../ui";
import { descriptionField, nameColumn, nameField } from "./collections";
import { Section } from "./system";

export const useApps = () => useQuery({ queryKey: ["apps"], queryFn: () => take(client.GET("/apps")), staleTime: 60_000 });

/** Choices for a policy: categories first, then apps, with those of the draft. */
export function appChoices(catalog: ReturnType<typeof useApps>["data"], config?: Config) {
  const categories = (catalog?.categories ?? []).map((c) => ({ value: c.name, label: `All of: ${c.title}`, category: true }));
  const known = (catalog?.apps ?? []).filter((a) => !a.own && !categories.some((c) => c.value === a.name)).map((a) => ({ value: a.name, label: a.title, category: false }));
  const own = (config?.apps ?? []).map((a) => ({ value: a.name, label: `${a.name} (your own)`, category: false }));
  return [...own, ...categories, ...known.sort((a, b) => a.label.localeCompare(b.label))];
}

const always: Field[] = [
  {
    key: "identifyApps",
    label: "Find out the app of every connection",
    type: "check",
    help: "Shows the app in the log for all policies that log. Policies that name apps work without this",
  },
];

export function Apps() {
  const { data } = useDraft();
  const catalog = useApps();
  const [search, setSearch] = useState("");
  const words = search.toLowerCase();
  const title = (name: string) => catalog.data?.categories.find((c) => c.name === name)?.title ?? name;
  const found = (catalog.data?.apps ?? []).filter((a) => !a.own && `${a.name} ${a.title} ${title(a.category)}`.toLowerCase().includes(words));
  return (
    <>
      <CollectionPage
        name="apps"
        noun="app"
        title="Apps"
        about="Name apps in a policy to allow or deny them on any port. Add your own for services the firewall does not know."
        empty="No apps of your own. The firewall already knows the apps below."
        fresh={() => ({ name: "", domains: [] })}
        columns={[nameColumn, { head: "Domains", cell: (i) => <Words of={i.domains} any="none" /> }]}
        fields={[
          nameField,
          descriptionField,
          { key: "domains", label: "Domains", type: "list", placeholder: "erp.example.com", help: "Names of its servers. Names below them count too" },
        ]}
      />
      {/* Each firewall decides this for itself, because it costs time for every connection. */}
      {data && scope.kind !== "shared" && (
        <div className="mt-6">
          <Section part={{ key: "system", title: "Recognition", fields: always }} config={data.config} look="plain" />
        </div>
      )}
      <div className="mt-6 mb-4">
        <input aria-label="Search known apps" type="search" className="field" placeholder="Search known apps" value={search} onChange={(e) => setSearch(e.target.value)} />
      </div>
      <Panel title="Known apps">
        <Table filtered head={["App", "Name in policies", "Category"]} empty={catalog.isPending ? "Loading…" : (catalog.error?.message ?? "Nothing matches.")}>
          {found.map((a) => (
            <tr key={a.name}>
              <Cell className="font-medium">{a.title}</Cell>
              <Cell className="font-mono text-xs">{a.name}</Cell>
              <Cell>
                {title(a.category)} <span className="font-mono text-xs text-soft">{a.category}</span>
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
    </>
  );
}
