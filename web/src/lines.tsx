import { Fragment, type ReactNode } from "react";
import type { Field } from "./form";
import { scope } from "./scope";

/**
 * Lays out inputs in the columns of grid. A checkbox has no label above it, so
 * next to an input it stands too high. Checkboxes get lines of their own.
 */
export function Lines({ fields, grid, children }: { fields: Field[]; grid: string; children: (f: Field) => ReactNode }) {
  const runs: { check: boolean; fields: Field[] }[] = [];
  for (const f of fields) {
    const check = f.type === "check" && scope.kind !== "shared"; // there it is a menu
    const last = runs.at(-1);
    if (last?.check === check) last.fields.push(f);
    else runs.push({ check, fields: [f] });
  }
  return (
    <div className={grid}>
      {runs.map((r) => (r.check ? (
        <div key={r.fields[0]!.key} className={`col-span-full ${grid}`}>
          {r.fields.map(children)}
        </div>
      ) : (
        <Fragment key={r.fields[0]!.key}>{r.fields.map(children)}</Fragment>
      )))}
    </div>
  );
}
