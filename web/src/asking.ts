import { createContext } from "react";

/** Opens the assistant from a dialog, which covers its button. Nothing for those who may not use it. */
export const Asking = createContext<(() => void) | null>(null);

/** Shows a conversation of the assistant. Nothing for those who may not use it. */
export const Discussing = createContext<((id: string) => void) | null>(null);

const enough = 20000;
const block = /^(address|article|dd|details|div|dl|dt|fieldset|form|h[1-6]|header|label|legend|li|ol|p|pre|section|summary|table|tr|ul)$/;
const secret = /passw|secret|token|\bkey\b|\bcode\b/i;

/** What a person can read in an element, without what is hidden or marked as private. */
function read(root: Element, room: number): string {
  let out = "";
  const line = () => {
    if (out && !out.endsWith("\n")) out += "\n";
  };
  const walk = (e: Element) => {
    for (const n of e.childNodes) {
      if (out.length > room) return;
      if (n instanceof Text) {
        out += n.data.replace(/\s+/g, " ");
        continue;
      }
      if (!(n instanceof Element) || n.matches("script, style, option, dialog, [data-private], [data-assistant]") || !n.checkVisibility()) continue;
      const name = n.getAttribute("aria-label") ?? "";
      if (n instanceof HTMLInputElement || n instanceof HTMLTextAreaElement || n instanceof HTMLSelectElement) {
        const label = [n.name, name, ...[...(n.labels ?? [])].map((l) => l.textContent)].join(" ");
        if (n.type === "password" || n.type === "file" || (n.value && secret.test(label))) out += " (hidden)";
        else if (n.type === "checkbox" || n.type === "radio") out += `${name} ${(n as HTMLInputElement).checked ? "[on]" : "[off]"} `;
        else out += `${name ? ` ${name}:` : ""} [${n instanceof HTMLSelectElement ? [...n.selectedOptions].map((o) => o.text).join(", ") : n.value}] `;
        continue;
      }
      const tag = n.tagName.toLowerCase();
      const own = block.test(tag);
      if (own) line();
      if (tag === "svg") {
        // An icon with a name says something, such as that a port is down.
        if (name) out += ` ${name} `;
        continue;
      }
      if (/^h[1-6]$/.test(tag)) out += "# ";
      if (!n.textContent?.trim() && name) out += name;
      walk(n);
      if (n instanceof HTMLTableCellElement) out += " | ";
      else if (own) line();
      else out += " ";
    }
  };
  walk(root);
  return out.replace(/ {2,}/g, " ").replace(/ ?\n ?/g, "\n").trim().slice(0, room);
}

/** The dialogs of the page, the one on top last. Those of the assistant itself do not count. */
export const dialogs = () => [...document.querySelectorAll<HTMLDialogElement>("dialog:modal")].filter((d) => !d.closest("[data-assistant]"));

/** What is on the screen, as text. A dialog comes first, because it is what somebody works on. */
export function readScreen(): string {
  let out = "";
  for (const d of dialogs().reverse()) out += `Dialog:\n${read(d, enough - out.length)}\n\n`;
  const main = document.querySelector("main");
  if (main && out.length < enough) out += `Page:\n${read(main, enough - out.length)}`;
  return [...out].slice(0, enough).join("").slice(0, enough);
}
