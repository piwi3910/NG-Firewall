export const mono = (v: unknown) => (v === undefined || v === "" ? "—" : <span className="font-mono">{String(v)}</span>);
