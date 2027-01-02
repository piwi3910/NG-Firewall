import { useDraft } from "../api";
import { CollectionPage, Words } from "../collection";
import type { Item } from "../form";
import { Tag } from "../ui";
import { addressObjects, descriptionField, disabledField, nameColumn, nameField, names, priorities, tagOptions, text } from "./collections";
import { serviceOptions } from "../services";
import { texts } from "../texts/tags";

/** The lowest number that no tag has. */
function free(taken: number[]) {
  let n = 1;
  while (taken.includes(n)) n++;
  return n;
}

export function TrafficTags() {
  const draft = useDraft();
  const used = (draft.data?.config.tags ?? []).map((t) => t.number);
  return (
    <div className="space-y-10">
      <CollectionPage
        name="tagging"
        noun="tagging rule"
        title="Traffic tags"
        about={texts.trafficTags}
        ordered
        empty="No tagging rules. Policies can set tags too."
        fresh={() => ({ name: "", tag: "" })}
        columns={[
          nameColumn,
          { head: "From zone", cell: text("from", "any") },
          { head: "Source", cell: (i) => <Words of={i.sources} any="any" /> },
          { head: "Destination", cell: (i) => <Words of={i.destinations} any="any" /> },
          { head: "Service", cell: (i) => <Words of={i.services} any="any" /> },
          { head: "DSCP", cell: (i) => <Words of={i.dscp} any="any" /> },
          { head: "Tag", cell: (i) => <Tag mono>{String(i.tag || "?")}</Tag> },
        ]}
        fields={[
          nameField,
          descriptionField,
          { key: "from", label: "From zone", help: texts.from, type: "choice", none: "Any zone", options: names("zones") },
          { key: "sources", label: "Sources", type: "list", only: true, options: addressObjects, help: texts.sources },
          { key: "destinations", label: "Destinations", type: "list", only: true, options: addressObjects, help: texts.destinations },
          { key: "services", label: "Services", type: "list", only: true, options: serviceOptions, help: texts.services },
          { key: "dscp", label: "Match DSCP", type: "list", only: true, options: priorities, help: texts.dscp },
          { key: "tag", label: "Set tag", help: texts.tag, type: "choice", options: tagOptions },
          disabledField,
        ]}
      />
      <CollectionPage
        name="tags"
        noun="traffic tag"
        title="Tags"
        about={texts.tags}
        empty="No traffic tags yet."
        fresh={() => ({ name: "", number: free(used) })}
        columns={[
          nameColumn,
          { head: "Mark", cell: (i: Item) => <span className="tabular-nums">{String(i.number)}</span> },
          { head: "DSCP", cell: text("dscp", "unchanged") },
          { head: "Route tag", cell: (i) => <span className="tabular-nums">{String(i.routeNumber ?? i.number)}</span> },
          { head: "BGP community", cell: text("community", "none") },
        ]}
        fields={[
          nameField,
          descriptionField,
          { key: "number", label: "Mark", type: "number", help: texts.number },
          { key: "dscp", label: "Set DSCP", type: "choice", none: "Unchanged", options: priorities, help: texts.dscp2 },
          { key: "routeNumber", label: "Route tag value", type: "number", placeholder: "The number above", help: texts.routeNumber },
          { key: "community", label: "BGP community", placeholder: "65001:100", help: texts.community },
        ]}
      />
    </div>
  );
}
