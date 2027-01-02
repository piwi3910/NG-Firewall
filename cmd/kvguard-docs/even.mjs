// Finds controls that stand next to each other with different heights, such as a
// button and the switch between settings and log. Runs in the page.
export function uneven() {
  const kinds = ".az-btn, .az-iconbtn, .az-seg, .field-several, input.field, button.field";
  // What is in a field or in a switch belongs to it. Values that wrap make a field higher, and that is fine.
  const wraps = (e) => e.matches(".field-several") && new Set([...e.children].map((c) => Math.round(c.getBoundingClientRect().top / 20))).size > 1;
  const root = [...document.querySelectorAll("dialog[open]")].at(-1) ?? document;
  const all = [...root.querySelectorAll(kinds)].filter((e) => e.checkVisibility({ visibilityProperty: true }) && !e.parentElement.closest(kinds) && !wraps(e)).map((e) => ({ e, r: e.getBoundingClientRect() }));
  const name = ({ e, r }) => `${(e.getAttribute("aria-label") || e.placeholder || e.innerText || e.id || e.className).replace(/\s+/g, " ").slice(0, 40)} (${Math.round(r.height * 10) / 10})`;
  const found = new Set();
  for (const [i, a] of all.entries())
    for (const b of all.slice(i + 1)) {
      const shared = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
      if (a.e.closest("[popover]") !== b.e.closest("[popover]")) continue; // an open menu covers what is below it
      if (shared < Math.min(a.r.height, b.r.height) / 2 || Math.abs(a.r.height - b.r.height) < 0.6) continue;
      let both = a.e.parentElement;
      while (!both.contains(b.e)) both = both.parentElement;
      // Parts of a page next to each other are not one row.
      if (both !== document.body && !both.matches("main") && !both.querySelector("section, [data-card], aside, table")) found.add(`${name(a)} and ${name(b)}`);
    }
  return [...found];
}
