import type { components } from "./schema";

type Desk = components["schemas"]["Desk"];

/**
 * Cards that came after people had arranged their dashboards. Those dashboards
 * get them once, on top of the one for the network, or else of the first one.
 * Who removes them does not get them back.
 */
const later = [
  { kind: "routing-table", width: 8, height: 3 },
  { kind: "routing-neighbors", width: 4, height: 3 },
];
export const offered = later.map((c) => c.kind);

export function caughtUp(desk: Desk): Desk {
  const boards = desk.dashboards;
  const board = boards?.find((b) => b.id === "network") ?? boards?.[0];
  const missing = later.filter((c) => !desk.offered?.includes(c.kind) && !boards?.some((b) => b.cards.some((x) => x.kind === c.kind)));
  if (!board || missing.length === 0) return desk;
  const more = missing.map((c) => ({ ...c, id: `later-${c.kind}` }));
  return { ...desk, dashboards: boards!.map((b) => (b === board ? { ...b, cards: [...more, ...b.cards] } : b)) };
}
