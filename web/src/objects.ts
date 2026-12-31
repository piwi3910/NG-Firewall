import type { Config } from "./api";

/** Names that can stand for a typed address: address objects with fixed contents, and the address plan. */
export const fixedObjects = (c: Config) =>
  [...c.addresses.filter((a) => (a.type ?? "static") === "static" || a.type === "group"), ...(c.subnets ?? []), ...(c.allocations ?? [])].map((x) => ({ value: x.name }));
