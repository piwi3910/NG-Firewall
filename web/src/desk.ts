import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { home, take } from "./api";
import { caughtUp, offered } from "./later";
import type { components } from "./schema";

type Schemas = components["schemas"];
export type Desk = Schemas["Desk"];
export type Dashboard = Schemas["Dashboard"];
export type Card = Schemas["DashboardCard"];

/** Enough to tell things of one person apart. */
export const fresh = () => Math.random().toString(36).slice(2, 8);

const cards = (...list: [kind: string, width: number, height: number, options?: Record<string, string>][]): Card[] =>
  list.map(([kind, width, height, options], i) => ({ id: `${kind}-${i}`, kind, width, height, ...(options && { options }) }));

/** What everybody starts with. It is saved only when somebody changes it, so newer versions can bring better ones. */
export const brought: Dashboard[] = [
  {
    id: "status", name: "Status",
    cards: cards(
      ["processor", 2, 1], ["memory", 2, 1], ["connections", 2, 1], ["temperature", 2, 1], ["blocked", 2, 1], ["configuration", 2, 1],
      ["system", 3, 3], ["traffic", 6, 3], ["protection", 3, 3],
      ["ports", 6, 2], ["decisions", 6, 2],
      ["top", 3, 3, { of: "devices" }], ["top", 3, 3, { of: "apps" }], ["top", 3, 3, { of: "destinations" }], ["stopped", 3, 3],
    ),
  },
  {
    id: "security", name: "Security",
    cards: cards(
      ["score", 3, 3], ["decisions", 6, 3], ["protection", 3, 3],
      ["threat-feed", 6, 3], ["threat-hours", 6, 3],
      ["attacks", 4, 3], ["behaviour", 4, 3], ["isolated", 4, 3],
      ["policies", 4, 3], ["threats", 4, 3], ["stopped", 4, 3],
    ),
  },
  {
    id: "network", name: "Network",
    cards: cards(
      ["sites", 7, 4], ["traffic", 5, 2], ["lines", 5, 2],
      ["routing-table", 8, 3], ["routing-neighbors", 4, 3],
      ["ports", 12, 2],
      ["vpn", 4, 3], ["routes", 4, 3], ["subnets", 4, 3],
      ["interfaces", 12, 4],
    ),
  },
  {
    id: "devices", name: "Devices",
    cards: cards(
      ["devices", 4, 3, { by: "kind" }], ["devices", 4, 3, { by: "system" }], ["new-devices", 4, 3],
      ["speeds", 4, 3], ["top", 4, 3, { of: "devices" }], ["top", 4, 3, { of: "user" }],
    ),
  },
];

/** Everything about the load balancer, for who wants a dashboard of it. */
export const balancerCards = () => structuredClone(cards(
  ["servers", 3, 3], ["balancer", 9, 3, { of: "requests" }],
  ["balancer", 4, 2, { of: "errors" }], ["balancer", 4, 2, { of: "response" }], ["balancer", 4, 2, { of: "up" }],
  ["frontends", 4, 3], ["published", 4, 3], ["server-list", 4, 3],
));

const key = ["desk"];

/** The dashboards and favourite pages of the person who signed in, and how to change them. */
export function useDesk() {
  const cache = useQueryClient();
  const desk = useQuery({ queryKey: key, queryFn: async () => caughtUp(await take(home.GET("/desk"))), staleTime: Infinity });
  // One after the other, so an older arrangement never arrives last.
  const save = useMutation({
    scope: { id: "desk" },
    mutationFn: async (body: Desk) => void (await take(home.PUT("/desk", { body }))),
    onError: () => cache.invalidateQueries({ queryKey: key }),
  });
  const change = (f: (d: { dashboards: Dashboard[]; favourites: string[] }) => void) => {
    const known = cache.getQueryData<Desk>(key);
    if (!known) return; // it could replace what is saved
    const now = structuredClone(known);
    const d = { dashboards: now.dashboards ?? structuredClone(brought), favourites: now.favourites ?? [] };
    const before = JSON.stringify(d.dashboards);
    f(d);
    // Who only chose a favourite still gets the dashboards of newer versions.
    const next: Desk = { favourites: d.favourites, ...((now.dashboards || JSON.stringify(d.dashboards) !== before) && { dashboards: d.dashboards, offered }) };
    cache.setQueryData(key, next);
    save.mutate(next);
  };
  const reset = () => {
    const next: Desk = { favourites: cache.getQueryData<Desk>(key)?.favourites ?? [] };
    cache.setQueryData(key, next);
    save.mutate(next);
  };
  return {
    loaded: desk.data !== undefined || desk.isError,
    dashboards: desk.data?.dashboards ?? brought,
    favourites: desk.data?.favourites ?? [],
    own: !!desk.data?.dashboards,
    error: save.error ?? desk.error,
    change,
    reset,
  };
}

/** The address of a dashboard. The first one is where everybody begins. */
export const dashboardPage = (all: Dashboard[], id: string) => (all[0]?.id === id ? "/" : `/dashboards/${id}`);
