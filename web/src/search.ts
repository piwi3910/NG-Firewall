/** The words of a search in the log, as the firewall understands them. See api/openapi.yaml. */

/** Separates words at spaces outside of quotation marks. */
export const words = (search: string): string[] => search.match(/(?:"[^"]*"?|[^\s"])+/g) ?? [];

const quoted = (v: string) => (/\s/.test(v) ? `"${v.replaceAll('"', "")}"` : v);

/** Asks for a value in one field, or leaves it out. */
export const word = (field: string, value: string, not = false) => `${not ? "-" : ""}${field}:${quoted(value)}`;

/** Adds a word, or takes it away when it is there. The opposite goes in both cases. */
export function toggle(search: string, w: string) {
  const list = words(search);
  const opposite = w.startsWith("-") ? w.slice(1) : `-${w}`;
  const rest = list.filter((x) => x !== w && x !== opposite);
  return (list.includes(w) ? rest : [...rest, w]).join(" ");
}

export const logPage = (search: string, back?: string) => `/log?${new URLSearchParams({ ...(search && { search }), ...(back && { back }) })}`;
