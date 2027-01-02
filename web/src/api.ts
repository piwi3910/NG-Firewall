import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import createClient from "openapi-fetch";
import type { components, paths } from "./schema";
import { live, scope } from "./scope";

type Schemas = components["schemas"];
export type Config = Schemas["Config"];
export type Draft = Schemas["Draft"];
export type Problem = Schemas["Problem"];
export type Change = Schemas["Change"];
export type Policy = Schemas["Policy"];
export type Version = Schemas["Version"];
export type Event = Schemas["Event"];
export type ModuleState = Schemas["ModuleState"];

/** The firewall that serves this page. Signing in and accounts are there. */
export const home = createClient<paths>({ baseUrl: "/api/v1" });

/** Where the API of the firewall is that the pages work on, for links and downloads. */
export const base = scope.kind === "firewall" ? `/api/v1/central/firewalls/${encodeURIComponent(scope.name)}/api` : "/api/v1";

/** The firewall that the pages work on. */
export const client = scope.kind === "firewall" ? createClient<paths>({ baseUrl: base }) : home;

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly problems: Problem[] = [],
    readonly reason?: Schemas["Error"]["reason"],
  ) {
    super(message);
  }
}

type Answer<T> = { data?: T; error?: Schemas["Error"]; response: Response };

/** Returns the data of an answer, or throws what the firewall said. */
export async function take<T>(request: Promise<Answer<T>>): Promise<T> {
  let answer: Answer<T>;
  try {
    answer = await request;
  } catch {
    throw new ApiError("The firewall does not answer. Check your connection to it.", 0);
  }
  if (!answer.response.ok) {
    throw new ApiError(answer.error?.message ?? `The firewall answered ${answer.response.status}`, answer.response.status, answer.error?.problems, answer.error?.reason);
  }
  return answer.data as T;
}

export const useSession = () =>
  useQuery({ queryKey: ["session"], queryFn: () => take(home.GET("/session")), retry: false, staleTime: Infinity });

/** What the signed-in user may do. The firewall checks it again. */
export function useRights() {
  const role = useSession().data?.role;
  return { look: role === "admin" || role === "operator" || role === "viewer", operate: role === "admin" || role === "operator", manage: role === "admin" };
}

export const useStatus = () =>
  useQuery({ queryKey: ["status"], queryFn: () => take(client.GET("/status")), refetchInterval: 5000 });

export const useInterfaces = (enabled = true) =>
  useQuery({ queryKey: ["interfaces"], queryFn: () => take(client.GET("/status/interfaces")), refetchInterval: 5000, enabled });

/** The maker and model of the network card that an interface is, such as Intel I226-V. */
export function useCards(enabled = true) {
  const { data } = useInterfaces(enabled && live);
  return (name: unknown) => data?.find((i) => i.name === name)?.card;
}

const useCapabilities = () =>
  useQuery({ queryKey: ["capabilities"], queryFn: () => take(client.GET("/status/capabilities")), refetchInterval: 10000, enabled: live });

export type Capability = Schemas["Capability"];

/**
 * What the hardware can do. A page offers a setting only if `can` says so, or if it is set already.
 * `found` names the parts. A configuration for several firewalls has everything.
 */
export function useHardware() {
  const { data } = useCapabilities();
  const of = (name: Capability["name"]) => data?.capabilities.find((c) => c.name === name);
  return {
    can: (name: Capability["name"]) => of(name)?.available ?? true,
    found: (name: Capability["name"]) => of(name)?.found ?? [],
    all: data?.capabilities ?? [],
    missing: data?.missing ?? [],
  };
}

export const useHistory = () => useQuery({ queryKey: ["history"], queryFn: () => take(client.GET("/config/history")) });

/** The draft of the firewall, also while working on a shared configuration. */
export const useWholeDraft = (enabled = true) =>
  useQuery({ queryKey: ["draft"], queryFn: () => take(client.GET("/config/draft")), refetchInterval: 15000, enabled });

/** The other end of central management, or the firewalls this one manages. */
export const useCentral = () => useQuery({ queryKey: ["central"], queryFn: () => take(client.GET("/status/central")), refetchInterval: 5000 });

/** The firewalls that work as one with this one. */
export const useCluster = () => useQuery({ queryKey: ["cluster"], queryFn: () => take(client.GET("/status/cluster")), refetchInterval: 2000 });

/** What the pages edit: the draft, or the shared configuration in it. */
export function useDraft() {
  const whole = useWholeDraft();
  const central = useCentral();
  if (scope.kind !== "shared" || !whole.data) return whole;
  const path = ["central", "shared", scope.name, "config"];
  const inside = <T extends { path: string[] }>(list: T[]) => list.filter((x) => samePath(x.path, path) && x.path.length > path.length).map((x) => ({ ...x, path: x.path.slice(path.length) }));
  const config = structuredClone(sharedConfig(whole.data.config, scope.name) ?? blank());
  // Shared policies name zones that exist on the firewalls.
  const zones = new Set([...whole.data.config.zones.map((z) => z.name), ...(central.data?.firewalls ?? []).flatMap((f) => f.zones ?? [])]);
  for (const p of config.policies) [p.from, p.to].forEach((z) => z && z !== "firewall" && zones.add(z));
  config.zones = [...zones].sort().map((name) => ({ name, interfaces: [] }));
  // To suggest names. Each firewall has its own of these too.
  config.interfaces = whole.data.config.interfaces;
  config.users = whole.data.config.users;
  // Every firewall gets the address plan, so shared policies can use its names.
  config.subnets = whole.data.config.subnets;
  config.allocations = whole.data.config.allocations;
  return { ...whole, data: { ...whole.data, config, changes: inside(whole.data.changes), problems: inside(whole.data.problems) } };
}

const sharedConfig = (c: Config, name: string) => c.central?.shared?.find((s) => s.name === name)?.config;

const blank = (): Config => ({
  system: { hostname: "" }, interfaces: [], zones: [], addresses: [], services: [], policies: [], sourceNat: [], destinationNat: [], routes: [], dhcp: [],
  dns: { forwarders: [] }, ntp: { servers: [] }, users: [], groups: [], devices: [], signIn: {},
});

/** Changes what the pages edit. The change runs on a copy of the latest draft. */
export function useEdit() {
  return useEditWith((config, change: (config: Config) => void) => {
    if (scope.kind !== "shared") return change(config);
    const { name } = scope;
    const s = config.central?.shared?.find((x) => x.name === name);
    if (!s) throw new ApiError("Somebody deleted this shared configuration.", 0);
    change((s.config ??= blank()));
  });
}

/** Changes the draft of the firewall itself. */
export const useEditWhole = () => useEditWith((config, change: (config: Config) => void) => change(config));

function useEditWith(apply: (config: Config, change: (config: Config) => void) => void) {
  const cache = useQueryClient();
  return useMutation({
    mutationFn: async (change: (config: Config) => void) => {
      const now = cache.getQueryData<Draft>(["draft"]) ?? (await take(client.GET("/config/draft")));
      const config = structuredClone(now.config);
      apply(config, change);
      return take(client.PUT("/config/draft", { body: { revision: now.revision, config } }));
    },
    onSuccess: (draft) => cache.setQueryData(["draft"], draft),
    onError: () => cache.invalidateQueries({ queryKey: ["draft"] }),
  });
}

/** Deletes a container or virtual machine from the draft. With erase, its data goes once the commit is confirmed. */
export function useDeleteWorkload() {
  const cache = useQueryClient();
  return useMutation({
    mutationFn: async ({ list, name, erase }: { list: "containers" | "virtualMachines"; name: string; erase: boolean }) => {
      const now = cache.getQueryData<Draft>(["draft"]) ?? (await take(client.GET("/config/draft")));
      const config = structuredClone(now.config);
      drop<{ name: string }>(config[list] ?? [], (x) => x.name === name);
      return take(client.PUT("/config/draft", { body: { revision: now.revision, config, deleteData: [...(now.deleteData ?? []), ...(erase ? [name] : [])] } }));
    },
    onSuccess: (draft) => cache.setQueryData(["draft"], draft),
    onError: () => cache.invalidateQueries({ queryKey: ["draft"] }),
  });
}

const sharedName = scope.kind === "shared" ? scope.name : undefined;

/** Gives an entry of the draft another name, also everywhere it is used. */
export function useRename() {
  const cache = useQueryClient();
  return useMutation({
    mutationFn: async (x: { collection: string; from: string; to: string }) => {
      const now = cache.getQueryData<Draft>(["draft"]) ?? (await take(client.GET("/config/draft")));
      return take(client.POST("/config/draft/rename", { body: { ...x, shared: sharedName, revision: now.revision } }));
    },
    onSuccess: (draft) => cache.setQueryData(["draft"], draft),
    onError: () => cache.invalidateQueries({ queryKey: ["draft"] }),
  });
}

/** Deletes an entry of the draft, and uses another one of the same list wherever it was used. */
export function useReplace() {
  const cache = useQueryClient();
  return useMutation({
    mutationFn: async (x: { collection: string; name: string; with: string }) => {
      const now = cache.getQueryData<Draft>(["draft"]) ?? (await take(client.GET("/config/draft")));
      return take(client.POST("/config/draft/replace", { body: { ...x, shared: sharedName, revision: now.revision } }));
    },
    onSuccess: (draft) => cache.setQueryData(["draft"], draft),
    onError: () => cache.invalidateQueries({ queryKey: ["draft"] }),
  });
}

/** What the search looks through: all that an entry says, without its uuid. */
export const textOf = (x: object) => JSON.stringify(Object.values({ ...x, uuid: undefined }), (key, v) => (key === "uuid" ? undefined : v));

/** Where the draft uses an entry. */
export const useReferences = (collection: string, name: string) => {
  const revision = useQueryClient().getQueryData<Draft>(["draft"])?.revision;
  return useQuery({
    queryKey: ["references", collection, name, revision],
    queryFn: () => take(client.GET("/config/draft/references", { params: { query: { collection, name, shared: sharedName } } })),
    placeholderData: (before, query) => (query?.queryKey[1] === collection && query.queryKey[2] === name ? before : undefined),
  });
};

/** Runs a request that changes more than the draft, then loads all again. */
export function useAction<A, T>(run: (arg: A) => Promise<T>) {
  const cache = useQueryClient();
  return useMutation({ mutationFn: run, onSettled: () => cache.invalidateQueries() });
}

export const samePath = (a: string[], b: string[]) => b.every((part, i) => a[i] === part);

/** Takes the first entry that matches out of a list. Somebody else can have deleted it already. */
export function drop<T>(list: T[], is: (x: T) => boolean) {
  const i = list.findIndex(is);
  if (i >= 0) list.splice(i, 1);
}

/** Sends a large file and tells how far it is, which fetch cannot do. */
export function send(path: string, file: Blob, progress: (percent: number) => void) {
  return new Promise<void>((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("PUT", `${base}${path}`);
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.upload.onprogress = (e) => progress(Math.round((e.loaded / e.total) * 100));
    x.onerror = () => reject(new ApiError("The upload was interrupted. Check your connection and choose the file again.", 0));
    x.onload = () => {
      if (x.status < 300) return resolve();
      let message = `The firewall answered ${x.status}`;
      try {
        message = JSON.parse(x.responseText).message ?? message;
      } catch {
        // Not from the firewall itself.
      }
      reject(new ApiError(message, x.status));
    };
    x.send(file);
  });
}
