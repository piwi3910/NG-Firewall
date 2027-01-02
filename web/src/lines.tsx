import { Fragment, type ReactNode } from "react";
import type { Field } from "./form";
import { scope } from "./scope";

/** Whether an input needs the whole width of a form. */
export const wholeLine = (f: Field) => f.type === "items" || f.type === "own" || f.type === "paragraphs";

/** Columns for the most inputs that follow each other, so that a few leave no empty ones. None means only checkboxes. */
function columns(inputs: number) {
  const grid = "grid gap-x-4 gap-y-3 *:min-w-0";
  if (inputs === 1) return grid;
  if (inputs === 2) return `${grid} @xl:grid-cols-2`;
  if (inputs === 4) return `${grid} @xl:grid-cols-2 @6xl:grid-cols-4`;
  return `${grid} @xl:grid-cols-2 @5xl:grid-cols-3`;
}

/**
 * Lays out inputs in the columns of grid. A checkbox has no label above it, so
 * next to an input it stands too high. Checkboxes get lines of their own.
 * Without grid, the columns fill the width of the form around it, which is a
 * `@container`.
 */
export function Lines({ fields, grid: given, children }: { fields: Field[]; grid?: string; children: (f: Field) => ReactNode }) {
  const runs: { check: boolean; fields: Field[] }[] = [];
  for (const f of fields) {
    const check = f.type === "check" && scope.kind !== "shared"; // there it is a menu
    const last = runs.at(-1);
    if (last?.check === check) last.fields.push(f);
    else runs.push({ check, fields: [f] });
  }
  const inputs = Math.max(...runs.filter((r) => !r.check).map((r) => r.fields.filter((f) => !wholeLine(f)).length), 0);
  const grid = given ?? columns(inputs);
  const checks = given ?? columns(inputs > 1 ? inputs : 0); // next to each other, also above a single wide input
  return (
    <div className={grid}>
      {runs.map((r, i) => (r.check ? (
        <div key={i} className={`col-span-full ${checks}`}>
          {r.fields.map(children)}
        </div>
      ) : (
        <Fragment key={i}>{r.fields.map(children)}</Fragment>
      )))}
    </div>
  );
}
