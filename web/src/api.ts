import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import createClient from "openapi-fetch";
import type { components, paths } from "./schema";

type Schemas = components["schemas"];
export type Config = Schemas["Config"];
export type Draft = Schemas["Draft"];
export type Problem = Schemas["Problem"];
export type Change = Schemas["Change"];
export type Policy = Schemas["Policy"];
export type Version = Schemas["Version"];
export type Event = Schemas["Event"];
export type ModuleState = Schemas["ModuleState"];

export const client = createClient<paths>({ baseUrl: "/api/v1" });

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
  useQuery({ queryKey: ["session"], queryFn: () => take(client.GET("/session")), retry: false, staleTime: Infinity });

/** What the signed-in user may do. The firewall checks it again. */
export function useRights() {
  const role = useSession().data?.role;
  return { look: role === "admin" || role === "operator" || role === "viewer", operate: role === "admin" || role === "operator", manage: role === "admin" };
}

export const useStatus = () =>
  useQuery({ queryKey: ["status"], queryFn: () => take(client.GET("/status")), refetchInterval: 5000 });

export const useInterfaces = () =>
  useQuery({ queryKey: ["interfaces"], queryFn: () => take(client.GET("/status/interfaces")), refetchInterval: 5000 });

export const useHistory = () => useQuery({ queryKey: ["history"], queryFn: () => take(client.GET("/config/history")) });

export const useDraft = () =>
  useQuery({ queryKey: ["draft"], queryFn: () => take(client.GET("/config/draft")), refetchInterval: 15000 });

/** Changes the draft. The change runs on a copy of the latest draft. */
export function useEdit() {
  const cache = useQueryClient();
  return useMutation({
    mutationFn: async (change: (config: Config) => void) => {
      const now = cache.getQueryData<Draft>(["draft"]) ?? (await take(client.GET("/config/draft")));
      const config = structuredClone(now.config);
      change(config);
      return take(client.PUT("/config/draft", { body: { revision: now.revision, config } }));
    },
    onSuccess: (draft) => cache.setQueryData(["draft"], draft),
    onError: () => cache.invalidateQueries({ queryKey: ["draft"] }),
  });
}

/** Runs a request that changes more than the draft, then loads all again. */
export function useAction<A, T>(run: (arg: A) => Promise<T>) {
  const cache = useQueryClient();
  return useMutation({ mutationFn: run, onSettled: () => cache.invalidateQueries() });
}

export const samePath = (a: string[], b: string[]) => b.every((part, i) => a[i] === part);
