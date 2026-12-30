/**
 * What the pages work on: this firewall, one that it manages, or a
 * configuration that it shares with several. Each browser tab has its own. A
 * change loads the page again, so nothing of the old one is left.
 */
export type Scope = { kind: "own" } | { kind: "firewall" | "shared"; name: string };

const key = "ngfw-scope";

function load(): Scope {
  try {
    const s = JSON.parse(sessionStorage.getItem(key) ?? "") as Scope;
    if ((s.kind === "firewall" || s.kind === "shared") && typeof s.name === "string") return s;
  } catch {
    // Nothing chosen yet.
  }
  return { kind: "own" };
}

export const scope: Readonly<Scope> = load();

export function enter(next: Scope, page = "/") {
  sessionStorage.setItem(key, JSON.stringify(next));
  window.location.assign(page);
}
