import type { components } from "./schema";

export type PortKind = components["schemas"]["PortKind"];

export const portKinds: Record<PortKind, string> = { copper: "Copper (RJ45)", sfp: "SFP or QSFP", wifi: "Wi-Fi", mobile: "Mobile network" };

/** A socket as it looks on the machine: RJ45, the cage of an SFP module, or the waves of a radio. One that nobody knows is drawn as RJ45. Say `quiet` where words around it tell the kind. */
export function PortIcon({ kind, up, width = 24, quiet }: { kind?: PortKind; up: boolean; width?: number; quiet?: boolean }) {
  const color = up ? "var(--color-good)" : "var(--color-line-strong)";
  const inside = { fill: up ? color : "none", fillOpacity: 0.35, stroke: color };
  const wave = { fill: "none", stroke: color, strokeWidth: 2.4, strokeLinecap: "round" as const };
  return (
    <svg viewBox="0 0 40 32" width={width} height={width * 0.8} className="shrink-0" {...(kind && !quiet ? { role: "img", "aria-label": portKinds[kind] } : { "aria-hidden": true })}>
      {kind && !quiet && <title>{portKinds[kind]}</title>}
      {kind === "sfp" ? (
        <>
          <rect x={2} y={6} width={36} height={20} rx={2} fill="var(--color-raised)" stroke={color} strokeWidth={1.6} />
          <rect x={6} y={10} width={28} height={12} rx={1} {...inside} />
          <line x1={20} x2={20} y1={10} y2={22} stroke={color} />
          <rect x={9.5} y={13} width={7} height={6} rx={1} fill="none" stroke={color} />
          <rect x={23.5} y={13} width={7} height={6} rx={1} fill="none" stroke={color} />
        </>
      ) : (
        <rect x={2} y={2} width={36} height={28} rx={3} fill="var(--color-raised)" stroke={color} strokeWidth={1.6} />
      )}
      {kind === "wifi" && (
        <>
          <path d="M9.5,14.5A15,15 0 0 1 30.5,14.5" {...wave} />
          <path d="M14,19A8.6,8.6 0 0 1 26,19" {...wave} />
          <circle cx={20} cy={24} r={2} fill={color} />
        </>
      )}
      {kind === "mobile" && [0, 1, 2, 3].map((n) => <rect key={n} x={9.5 + n * 5.6} y={20 - n * 4} width={4} height={5 + n * 4} rx={0.8} {...inside} />)}
      {(!kind || kind === "copper") && (
        <>
          <path d="M8,25V13H13V9H27V13H32V25Z" {...inside} />
          {[12, 15.2, 18.4, 21.6, 24.8, 28].map((x) => (
            <line key={x} x1={x} x2={x} y1={21} y2={25} stroke={color} />
          ))}
        </>
      )}
    </svg>
  );
}
