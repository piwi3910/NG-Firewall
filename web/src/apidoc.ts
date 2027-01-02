/** Reads the OpenAPI file of the firewall for the page that shows it. Only the parts of OpenAPI that api/openapi.yaml uses. */
export type Shape = {
  $ref?: string; type?: string; description?: string; format?: string; properties?: Record<string, Shape>; required?: string[]; items?: Shape; additionalProperties?: boolean | Shape;
  enum?: unknown[]; default?: unknown; examples?: unknown[]; minimum?: number; maximum?: number; minLength?: number; maxLength?: number; minItems?: number; maxItems?: number; pattern?: string;
};
export type Parameter = { $ref?: string; name: string; in: "path" | "query" | "header"; required?: boolean; description?: string; schema?: Shape };
type Content = Record<string, { schema?: Shape }>;
export type Answer = { $ref?: string; description?: string; content?: Content };
type Raw = { operationId: string; summary: string; description?: string; tags?: string[]; security?: unknown[]; parameters?: Parameter[]; requestBody?: { required?: boolean; description?: string; content: Content }; responses: Record<string, Answer>; "x-roles"?: string[]; "x-session-only"?: boolean };
export type Doc = { info: { description?: string; version: string }; tags?: { name: string; description?: string }[]; paths: Record<string, Record<string, Raw>>; components: { schemas: Record<string, Shape>; parameters?: Record<string, Parameter>; responses?: Record<string, Answer> } };

export type Operation = {
  id: string; method: string; path: string; tag: string; summary: string; description?: string; parameters: Parameter[];
  /** What the request carries, and as which type. */
  body?: { type: string; schema: Shape; required: boolean };
  answers: { code: string; description?: string; type?: string; schema?: Shape }[];
  /** Works without signing in. */
  open: boolean;
  /** The roles that may use it. Without them, everybody who signed in may. */
  roles?: string[];
  /** Not with an API token. */
  sessionOnly: boolean;
  /** What a page cannot send: a WebSocket, or a way to another site. */
  elsewhere?: "socket" | "redirect";
};

/** What a reference points to. */
function resolved<T extends { $ref?: string }>(doc: Doc, x: T): T {
  if (!x.$ref) return x;
  let at: unknown = doc;
  for (const part of x.$ref.split("/").slice(1)) at = (at as Record<string, unknown> | undefined)?.[part];
  // Words next to a reference are about this use of it.
  const { $ref: _, ...here } = x;
  return { ...(at as T), ...here };
}

export const shape = (doc: Doc, s: Shape): Shape => resolved(doc, s);

const named = (s: Shape) => s.$ref?.split("/").pop();

/** The type in words, such as "list of Policy". */
export function typeOf(doc: Doc, s: Shape): string {
  const x = shape(doc, s);
  if (x.type === "array") return `list of ${x.items ? typeOf(doc, x.items) : "anything"}`;
  if (x.type === "object" || x.properties) return named(s) ?? "object";
  return [x.type ?? "anything", x.format && `(${x.format})`].filter(Boolean).join(" ");
}

/** The shape whose properties one can open: its own, or those of the entries of a list. */
export function inside(doc: Doc, s: Shape): Shape | undefined {
  const x = shape(doc, s);
  if (x.properties) return x;
  if (x.type === "array" && x.items) return inside(doc, x.items);
  if (typeof x.additionalProperties === "object") return inside(doc, x.additionalProperties);
  return undefined;
}

/** What limits a value, in words. */
export function limits(x: Shape): string[] {
  const range = (low: number | undefined, high: number | undefined, unit: string) =>
    low !== undefined && high !== undefined ? [`${low} to ${high}${unit}`] : low !== undefined ? [`at least ${low}${unit}`] : high !== undefined ? [`at most ${high}${unit}`] : [];
  return [...range(x.minimum, x.maximum, ""), ...range(x.minLength, x.maxLength, " characters"), ...range(x.minItems, x.maxItems, " entries"), ...(x.pattern ? [`pattern ${x.pattern}`] : [])];
}

/** The smallest value that has all that is required. It shows the form, and is a start to type in. */
export function example(doc: Doc, s: Shape, around: string[] = []): unknown {
  const x = shape(doc, s);
  if (x.default !== undefined) return x.default;
  if (x.examples?.length) return x.examples[0];
  if (x.enum?.length) return x.enum[0];
  if (x.type === "array") return [];
  if (x.type === "integer" || x.type === "number") return x.minimum ?? 0;
  if (x.type === "boolean") return false;
  if (x.type === "object" || x.properties) {
    const name = named(s);
    if (name && around.includes(name)) return {};
    return Object.fromEntries((x.required ?? []).map((k) => [k, example(doc, x.properties?.[k] ?? {}, name ? [...around, name] : around)]));
  }
  return "";
}

const methods = ["get", "post", "put", "patch", "delete"];

export function operations(doc: Doc): Operation[] {
  return Object.entries(doc.paths).flatMap(([path, all]) =>
    Object.entries(all).filter(([m]) => methods.includes(m)).map(([method, o]): Operation => {
      const body = Object.entries(o.requestBody?.content ?? {})[0];
      const codes = Object.keys(o.responses);
      return {
        id: o.operationId, method, path, tag: o.tags?.[0] ?? "Other", summary: o.summary, description: o.description,
        parameters: (o.parameters ?? []).map((p) => resolved(doc, p)),
        body: body && { type: body[0], schema: body[1].schema ?? {}, required: o.requestBody?.required ?? false },
        answers: Object.entries(o.responses).map(([code, r]) => {
          const a = resolved(doc, r);
          const content = Object.entries(a.content ?? {});
          return { code, description: a.description, type: content.map(([t]) => t).join(", ") || undefined, schema: content[0]?.[1].schema };
        }),
        open: o.security?.length === 0, roles: o["x-roles"], sessionOnly: o["x-session-only"] ?? false,
        elsewhere: codes.includes("101") ? "socket" : codes.includes("302") ? "redirect" : undefined,
      };
    }),
  );
}

/** Whether an operation has all words that somebody searches for. */
export function matches(o: Operation, search: string) {
  const text = `${o.method} ${o.path} ${o.id} ${o.summary} ${o.tag} ${o.description ?? ""} ${o.parameters.map((p) => p.name).join(" ")}`.toLowerCase();
  return search.toLowerCase().split(/\s+/).every((w) => text.includes(w));
}

/** The address with what was typed, or the parameters that are still missing. */
export function address(o: Operation, values: Record<string, string>): { url: string; missing: string[] } {
  const missing = o.parameters.filter((p) => p.required && !values[p.name]).map((p) => p.name);
  const path = o.path.replace(/\{([^}]+)\}/g, (whole, name: string) => (values[name] ? encodeURIComponent(values[name]) : whole));
  const query = new URLSearchParams(o.parameters.filter((p) => p.in === "query" && values[p.name]).map((p) => [p.name, values[p.name]!]));
  return { url: query.size ? `${path}?${query}` : path, missing };
}

const quoted = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`;

/** The same request for a shell. The token stays out of it. */
export function curl(o: Operation, url: string, body?: string) {
  const parts = [`curl${o.method === "get" ? "" : ` -X ${o.method.toUpperCase()}`} ${quoted(url)}`];
  if (!o.open) parts.push(`-H "Authorization: Bearer $KVGUARD_TOKEN"`);
  if (o.body?.type === "application/json" && body) parts.push("-H 'Content-Type: application/json'", `-d ${quoted(body)}`);
  else if (o.body && o.body.type !== "application/json") parts.push(`-H 'Content-Type: ${o.body.type}'`, "--data-binary @FILE");
  return parts.join(" \\\n  ");
}
