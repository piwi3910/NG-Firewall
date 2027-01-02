import type { Config } from "../api";
import { CollectionPage, Words } from "../collection";
import type { Item } from "../form";
import { fileTypes, knownFileTypes, useKnownFileTypes } from "../known";
import { texts } from "../texts/filetypes";
import { descriptionField, nameColumn, nameField } from "./collections";

/** What blocks or excepts a file type. */
const users = (c: Config, name: string) => {
  const has = (l?: string[]) => !!l?.includes(name);
  return [
    ...[...c.policies, ...(c.ruleSets ?? []).flatMap((s) => s.policies)].filter((p) => has(p.blockFileTypes)).map((p) => p.name),
    ...(c.reverseProxies ?? []).filter((r) => has(r.limits?.blockFileTypes) || r.routes?.some((x) => has(x.limits?.blockFileTypes))).map((r) => r.name),
    ...(has(c.proxy?.blockFileTypes) ? ["proxy"] : []),
    ...(has(c.antivirus?.exceptFileTypes) ? ["malware scanning"] : []),
    ...(c.fileTypes ?? []).filter((t) => has(t.members)).map((t) => t.name),
  ];
};

export function FileTypes() {
  useKnownFileTypes();
  return (
    <CollectionPage
      name="fileTypes"
      noun="file type"
      title="File types"
      about={texts.fileTypes}
      empty="No file types of your own yet."
      others={[{ key: "ready", title: "Ready-made", about: texts.readyMade, of: (c) => knownFileTypes(c) as unknown as Item[] }]}
      fresh={() => ({ name: "" })}
      columns={[
        nameColumn,
        { head: "Extensions", cell: (i) => <Words of={i.extensions} any="" /> },
        { head: "Includes", cell: (i) => <Words of={i.members} any="" /> },
        { head: "Used by", cell: (i, c) => <Words of={users(c, String(i.name))} any="nothing" /> },
      ]}
      fields={[
        nameField,
        descriptionField,
        { key: "extensions", label: "Extensions", type: "list", placeholder: "exe", help: texts.extensions },
        { key: "members", label: "Included file types", type: "list", only: true, any: "None", options: fileTypes, help: texts.members },
      ]}
    />
  );
}
