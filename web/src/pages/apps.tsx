import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { client, type Config, take, useDraft } from "../api";
import { CollectionPage, Words } from "../collection";
import type { Field } from "../form";
import { scope } from "../scope";
import { Button, Cell, Panel, Table } from "../ui";
import { descriptionField, nameColumn, nameField } from "./collections";
import { Section } from "./system";

export const useApps = () => useQuery({ queryKey: ["apps"], queryFn: () => take(client.GET("/apps")), staleTime: 60_000 });

type Catalog = NonNullable<ReturnType<typeof useApps>["data"]>;
type Known = Catalog["apps"][number];

/** The categories of an app, as policies see them: its own and those of the apps it is a part of. */
function categoriesOf(app: Known, all: Map<string, Known>) {
  return new Set([app.category, ...(app.partOf ?? []).map((p) => all.get(p)?.category ?? p)]);
}

/** Choices for a policy, in groups: those of the draft, whole categories, then the apps of each category. */
export function appChoices(catalog?: Catalog, config?: Config) {
  const own = (config?.apps ?? []).map((a) => ({ value: a.name, label: a.name, group: "Yours" }));
  const mine = new Set(own.map((a) => a.value));
  const categories = (catalog?.categories ?? []).filter((c) => !mine.has(c.name));
  const byLabel = (a: { label: string }, b: { label: string }) => a.label.localeCompare(b.label);
  return [
    ...own,
    ...categories.map((c) => ({ value: c.name, label: `All of: ${c.title}`, group: "Whole categories" })),
    ...(catalog?.categories ?? []).flatMap((c) =>
      (catalog?.apps ?? [])
        // An app with the name of a category would stand for all of it.
        .filter((a) => !a.own && a.category === c.name && !mine.has(a.name) && !categories.some((x) => x.name === a.name))
        .map((a) => ({ value: a.name, label: a.title, group: c.title }))
        .sort(byLabel),
    ),
  ];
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
  const [category, setCategory] = useState("");
  const words = search.trim().toLowerCase();
  const known = (catalog.data?.apps ?? []).filter((a) => !a.own);
  const all = new Map(known.map((a) => [a.name, a]));
  const categories = catalog.data?.categories ?? [];
  const title = (name: string) => categories.find((c) => c.name === name)?.title ?? all.get(name)?.title ?? name;
  const found = known
    .filter((a) => !category || categoriesOf(a, all).has(category))
    .filter((a) => `${a.name} ${a.title} ${title(a.category)}`.toLowerCase().includes(words))
    .sort((a, b) => a.title.localeCompare(b.title));
  const count = (n: number) => `${n.toLocaleString()} ${n === 1 ? "app" : "apps"}`;
  return (
    <>
      <CollectionPage
        name="apps"
        noun="app"
        title="Apps"
        about="Name apps, or whole categories, in a policy to allow or deny them on any port. Add your own for services the firewall does not know."
        empty="No apps of your own. The firewall already knows the apps below."
        fresh={() => ({ name: "", domains: [] })}
        columns={[nameColumn, { head: "Domains", cell: (i) => <Words of={i.domains} any="none" /> }]}
        fields={[
          nameField,
          descriptionField,
          { key: "domains", label: "Domains", type: "list", placeholder: "erp.example.com", help: "Names of its servers. Names below them count too. With the name of a known app, yours takes its place" },
        ]}
      />
      {/* Each firewall decides this for itself, because it costs time for every connection. */}
      {data && scope.kind !== "shared" && (
        <div className="mt-6">
          <Section part={{ key: "system", title: "Recognition", fields: always }} config={data.config} look="plain" />
        </div>
      )}
      <div className="mt-6 mb-4 flex flex-wrap gap-3">
        <input aria-label="Search known apps" type="search" className="field min-w-56 flex-1" placeholder="Search known apps" value={search} onChange={(e) => setSearch(e.target.value)} />
        <select aria-label="Category" className="field min-w-56 flex-1" value={category} onChange={(e) => setCategory(e.target.value)}>
          <option value="">All categories</option>
          {categories.map((c) => (
            <option key={c.name} value={c.name}>
              {c.title}
            </option>
          ))}
        </select>
      </div>
      {words || category ? (
        <Panel title={`Known apps: ${count(found.length)}`}>
          <Table filtered head={["App", "Name in policies", "Category"]} empty="Nothing matches.">
            {found.map((a) => (
              <tr key={a.name}>
                <Cell className="font-medium">{a.title}</Cell>
                <Cell className="font-mono text-xs">{a.name}</Cell>
                <Cell>
                  {title(a.category)} <span className="font-mono text-xs text-soft">{a.category}</span>
                  {a.partOf && <span className="block text-xs text-soft">Also covered by {a.partOf.map(title).join(", ")}</span>}
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      ) : (
        <Panel title={catalog.data ? `Known apps: ${count(known.length)} in ${categories.length} categories` : "Known apps"}>
          <Table filtered head={["Category", "Name in policies", "Apps", ""]} empty={catalog.isPending ? "Loading…" : (catalog.error?.message ?? "None.")}>
            {categories.map((c) => (
              <tr key={c.name}>
                <Cell className="font-medium">{c.title}</Cell>
                <Cell className="font-mono text-xs">{c.name}</Cell>
                <Cell className="tabular-nums">{known.filter((a) => categoriesOf(a, all).has(c.name)).length}</Cell>
                <Cell className="text-right">
                  <Button aria-label={`Show ${c.title}`} onClick={() => setCategory(c.name)}>
                    Show
                  </Button>
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
    </>
  );
}
