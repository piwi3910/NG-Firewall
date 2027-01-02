import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { client, type Config, take } from "../api";
import { CollectionPage, Words } from "../collection";
import { scope } from "../scope";
import { Button, Cell, Notice, Panel, Table, Tag, when } from "../ui";
import { descriptionField, nameColumn, nameField } from "./collections";

const onFirewall = scope.kind !== "shared";
type Filter = NonNullable<Config["webFilters"]>[number];

/** What a filter does, in a few words. */
export const filterWords = (f: Filter, title: (c: string) => string) =>
  f.onlyAllowed
    ? [`Only ${(f.allow ?? []).length} allowed`]
    : [...(f.categories ?? []).map(title), ...(f.block?.length ? [f.block.length === 1 ? f.block[0]! : `${f.block.length} own websites`] : [])];

const useCategories = () => useQuery({ queryKey: ["web-categories"], queryFn: () => take(client.GET("/web-filter/categories")), refetchInterval: 15_000 });

function Test() {
  const [typed, setTyped] = useState("");
  const [site, setSite] = useState("");
  const known = useCategories();
  const check = useQuery({
    queryKey: ["web-filter-check", site],
    queryFn: () => take(client.GET("/web-filter/check", { params: { query: { site } } })),
    enabled: !!site,
    placeholderData: keepPreviousData,
  });
  const ask = (e: FormEvent) => {
    e.preventDefault();
    // People paste addresses of pages.
    const name = typed.trim().replace(/^[a-z]+:\/\//i, "").replace(/[/?#].*$/, "").replace(/:\d+$/, "");
    setTyped(name);
    if (name === site) void check.refetch();
    else setSite(name);
  };
  const title = (c: string) => known.data?.categories.find((x) => x.name === c)?.title ?? c;
  return (
    <Panel title="Test a website" className="mt-4">
      <div className="space-y-3 px-4 py-4">
        <form onSubmit={ask} className="flex flex-wrap gap-3">
          <input aria-label="Website" className="field min-w-56 flex-1" placeholder="www.example.com" value={typed} onChange={(e) => setTyped(e.target.value)} />
          <Button type="submit" disabled={!typed.trim()}>
            Test
          </Button>
        </form>
        {check.error && <Notice tone="bad">{check.error.message}</Notice>}
        {site && check.data && (
          <div role="status" className="space-y-2 text-sm">
            <p>
              <b className="font-medium">{check.data.site}</b> {check.data.categories.length ? `is in: ${check.data.categories.map(title).join(", ")}.` : "is in none of the downloaded categories."}
            </p>
            <ul className="space-y-1.5">
              {check.data.filters.map((f) => (
                <li key={f.name} className="flex flex-wrap items-center gap-2">
                  <Tag tone={f.blocked ? "bad" : "good"}>{f.blocked ? "blocked" : "allowed"}</Tag> by {f.name}
                  {f.reason && <span className="text-soft">{f.reason}</span>}
                </li>
              ))}
            </ul>
            <p className="text-xs text-soft">{check.data.filters.length ? "This is what the saved filters do. Changes in the draft count after you commit them." : "No filters are saved yet. Commit one to test it."}</p>
          </div>
        )}
      </div>
    </Panel>
  );
}

function Lists() {
  const { data, error } = useCategories();
  return (
    <Panel title="Categories" className="mt-4">
      <Table filtered head={["Category", "Websites", "Checked for changes"]} empty={error?.message ?? "Loading…"}>
        {(data?.categories ?? []).map((c) => (
          <tr key={c.name}>
            <Cell>
              <span className="font-medium">{c.title}</span>
              <span className="block text-xs text-soft">{c.description}</span>
            </Cell>
            <Cell className="tabular-nums">{c.domains?.toLocaleString()}</Cell>
            <Cell>
              {c.error && <span className="block text-bad">{c.error}</span>}
              {c.updated ? when(c.updated) : !c.error && <span className="text-soft">{c.used ? "downloading" : "downloaded once a filter uses it"}</span>}
            </Cell>
          </tr>
        ))}
      </Table>
      {data && (
        <p className="px-4 py-3 text-xs text-soft">
          {data.credit}.{" "}
          <a className="text-link" href={data.terms} target="_blank" rel="noreferrer">
            Terms and corrections
          </a>
        </p>
      )}
    </Panel>
  );
}

export function WebFilters() {
  const known = useCategories();
  const title = (c: string) => known.data?.categories.find((x) => x.name === c)?.title ?? c;
  return (
    <CollectionPage
      name="webFilters"
      noun="web filter"
      title="Web filters"
      about="Which websites people may visit. Name a filter in a policy that allows traffic, and it holds for the devices and times of that policy."
      empty="No web filters yet. Policies that allow traffic allow every website."
      fresh={() => ({ name: "" })}
      columns={[
        nameColumn,
        { head: "Blocks", cell: (i) => (i.onlyAllowed ? "Everything else" : <Words of={filterWords(i as unknown as Filter, title)} any="nothing" />) },
        { head: "Always allows", cell: (i) => <Words of={i.allow} any="none" /> },
        { head: "Used by", cell: (i, c) => <Words of={[...c.policies, ...(c.ruleSets ?? []).flatMap((s) => s.policies)].filter((p) => p.webFilter === i.name).map((p) => p.name)} any="no policy" /> },
      ]}
      fields={[
        nameField,
        descriptionField,
        { key: "onlyAllowed", label: "Block every website that is not allowed below", type: "check" },
        {
          key: "categories",
          label: "Block these kinds of websites",
          type: "list",
          only: true,
          any: "None",
          options: () => (known.data?.categories ?? []).map((c) => ({ value: c.name, label: c.title })),
          show: (i) => !i.onlyAllowed,
        },
        { key: "block", label: "Also block", type: "list", placeholder: "example.com", help: "Names below them count too", show: (i) => !i.onlyAllowed },
        { key: "allow", label: "Always allow", type: "list", placeholder: "school.example.com", help: "Names below them count too. A website often needs others for its pictures or sign-in. The log shows what was blocked" },
        {
          key: "unnamed",
          label: "Connections that name no website",
          type: "choice",
          none: "Allow",
          options: () => [{ value: "block", label: "Block" }],
          help: "Such as games, calls and VPNs",
        },
      ]}
    >
      {onFirewall && <Test />}
      <Lists />
    </CollectionPage>
  );
}
