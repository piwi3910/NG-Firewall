import type { Topic } from "../help";

/** Help behind the question marks of pages/cluster.tsx. */
export const texts = {
  cluster: { doc: "cluster", text: "High availability (HA) with two firewalls: shared configuration, synchronised sessions and automatic failover, as active/backup or active/active." },
  link: { doc: "cluster", text: "Dedicated port for the HA link between the two members. It carries heartbeats and session synchronisation. Connect it directly and do not put it into a zone." },
  interfaces: { doc: "cluster", text: "Interfaces that this member serves while both are up (active/active). Interfaces without a member belong to the first one. Empty on both gives active/backup." },
  addresses: { doc: "cluster", text: "Single addresses that this member serves while both are up, such as `203.0.113.3/24`. They have to be on an interface. With one public address each, both members can use the same internet line." },
  failback: { doc: "cluster", text: "Preemption: whether a member takes its work back once it returns. Automatic preempts only in active/active. In active/backup the other member keeps the work, which avoids a second interruption." },
} satisfies Record<string, Topic>;
