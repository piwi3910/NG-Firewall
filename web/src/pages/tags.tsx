import { useDraft } from "../api";
import { CollectionPage, Words } from "../collection";
import type { Item } from "../form";
import { Tag } from "../ui";
import { descriptionField, disabledField, nameColumn, nameField, names, priorities, tagOptions, text } from "./collections";
import { serviceOptions } from "../services";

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
        about="Tagging rules mark new connections as they arrive, before NAT and routing. The first match sets the tag. Policies, NAT, policy routes and speed limits can then ask for the tag, and a policy can replace it."
        ordered
        empty="No tagging rules. Policies can set tags too."
        fresh={() => ({ name: "", tag: "" })}
        columns={[
          nameColumn,
          { head: "From zone", cell: text("from", "any") },
          { head: "Source", cell: (i) => <Words of={i.sources} any="any" /> },
          { head: "Destination", cell: (i) => <Words of={i.destinations} any="any" /> },
          { head: "Service", cell: (i) => <Words of={i.services} any="any" /> },
          { head: "Priority", cell: (i) => <Words of={i.dscp} any="any" /> },
          { head: "Tag", cell: (i) => <Tag mono>{String(i.tag || "?")}</Tag> },
        ]}
        fields={[
          nameField,
          descriptionField,
          { key: "from", label: "From zone", type: "choice", none: "Any zone", options: names("zones") },
          { key: "sources", label: "Sources", type: "list", only: true, options: names("addresses"), help: "Empty means any address" },
          { key: "destinations", label: "Destinations", type: "list", only: true, options: names("addresses"), help: "As the sender sees them, before a port forward. Empty means any address" },
          { key: "services", label: "Services", type: "list", only: true, options: serviceOptions, help: "Empty means any service" },
          { key: "dscp", label: "Priority in the packets (DSCP)", type: "list", only: true, options: priorities, help: "Such as ef, which phones use for calls. Empty means any" },
          { key: "tag", label: "Set the tag", type: "choice", options: tagOptions },
          disabledField,
        ]}
      />
      <CollectionPage
        name="tags"
        noun="tag"
        title="Tags"
        about="The same tag also works on routes. Static routes and BGP neighbors can set one, and routing protocols can choose routes by it."
        empty="No tags yet."
        fresh={() => ({ name: "", number: free(used) })}
        columns={[
          nameColumn,
          { head: "Number", cell: (i: Item) => <span className="tabular-nums">{String(i.number)}</span> },
          { head: "Priority", cell: text("dscp", "unchanged") },
          { head: "On routes", cell: (i) => <span className="tabular-nums">{String(i.routeNumber ?? i.number)}</span> },
          { head: "BGP community", cell: text("community", "none") },
        ]}
        fields={[
          nameField,
          descriptionField,
          { key: "number", label: "Number", type: "number", help: "From 1 to 4095. Every tag has its own" },
          { key: "dscp", label: "Give the packets this priority (DSCP)", type: "choice", none: "Leave it unchanged", options: priorities, help: "Traffic shaping and other routers follow it. These connections skip the fast path" },
          { key: "routeNumber", label: "Number on routes", type: "number", placeholder: "The number above", help: "Only when other routers use another one" },
          { key: "community", label: "BGP community", placeholder: "65001:100", help: "Stands for the tag on routes from and to BGP neighbors, which know no tags" },
        ]}
      />
    </div>
  );
}
