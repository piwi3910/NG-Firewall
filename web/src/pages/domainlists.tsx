import type { Config } from "../api";
import { CollectionPage, Words } from "../collection";
import { domainLists } from "../known";
import { texts } from "../texts/domainlists";
import { descriptionField, nameColumn, nameField } from "./collections";

/** What blocks, allows or excepts the domains of a list. */
const users = (c: Config, name: string) => {
  const has = (l?: string[]) => !!l?.includes(name);
  const dns = c.dnsFilter;
  return [
    ...(c.webFilters ?? []).filter((f) => has(f.block) || has(f.allow)).map((f) => f.name),
    ...(has(c.proxy?.blockSites) ? ["proxy"] : []),
    ...(has(dns?.allow) || has(dns?.suspicious?.ignore) ? ["DNS filtering"] : []),
    ...(dns?.groups ?? []).filter((g) => has(g.allow)).map((g) => g.name),
    ...(has(c.decryption?.exceptHosts) ? ["SSL inspection"] : []),
    ...(has(c.antivirus?.exceptHosts) ? ["malware scanning"] : []),
    ...(c.domainLists ?? []).filter((l) => has(l.members)).map((l) => l.name),
  ];
};

export function DomainLists() {
  return (
    <CollectionPage
      name="domainLists"
      noun="domain list"
      title="Domain lists"
      about={texts.domainLists}
      empty="No domain lists yet."
      fresh={() => ({ name: "" })}
      columns={[
        nameColumn,
        { head: "Domains", cell: (i) => <Words of={i.domains} any="" /> },
        { head: "Includes", cell: (i) => <Words of={i.members} any="" /> },
        { head: "Used by", cell: (i, c) => <Words of={users(c, String(i.name))} any="nothing" /> },
      ]}
      fields={[
        nameField,
        descriptionField,
        { key: "domains", label: "Domains", type: "list", placeholder: "example.com", help: texts.domains },
        { key: "members", label: "Included domain lists", type: "list", only: true, any: "None", options: domainLists, help: texts.members },
      ]}
    />
  );
}
