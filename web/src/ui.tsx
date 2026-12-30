import { X } from "lucide-react";
import { type ButtonHTMLAttributes, type ReactNode, useEffect, useRef } from "react";

const looks = {
  main: "bg-accent text-on-accent hover:opacity-90",
  plain: "border border-line bg-panel hover:bg-raised",
  quiet: "text-soft hover:bg-raised hover:text-ink",
  danger: "border border-line bg-panel text-bad hover:bg-raised",
};

export function Button({ look = "plain", className = "", ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { look?: keyof typeof looks }) {
  return (
    <button
      type="button"
      className={`inline-flex min-h-9 items-center justify-center gap-2 rounded-md px-3 font-medium whitespace-nowrap transition-colors disabled:opacity-45 ${looks[look]} ${className}`}
      {...rest}
    />
  );
}

export function IconButton({ label, children, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { label: string }) {
  return (
    <Button look="quiet" aria-label={label} title={label} className="min-w-9 px-0" {...rest}>
      {children}
    </Button>
  );
}

const tones = {
  good: "text-good bg-good/12",
  warn: "text-warn bg-warn/12",
  bad: "text-bad bg-bad/12",
  plain: "text-ink bg-raised",
};

export function Tag({ tone = "plain", children }: { tone?: keyof typeof tones; children: ReactNode }) {
  return <span className={`inline-block rounded px-1.5 py-0.5 text-xs font-medium whitespace-nowrap ${tones[tone]}`}>{children}</span>;
}

export function Notice({ tone, children }: { tone: "good" | "warn" | "bad"; children: ReactNode }) {
  return (
    <div role={tone === "bad" ? "alert" : "status"} className={`rounded-md px-3 py-2 ${tones[tone]}`}>
      {children}
    </div>
  );
}

export function PageHead({ title, about, children }: { title: string; about?: string; children?: ReactNode }) {
  return (
    <header className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold">{title}</h1>
        {about && <p className="mt-1 max-w-2xl text-soft">{about}</p>}
      </div>
      {children}
    </header>
  );
}

export function Panel({ title, children, className = "" }: { title?: string; children: ReactNode; className?: string }) {
  return (
    <section className={`rounded-lg border border-line bg-panel ${className}`}>
      {title && <h2 className="border-b border-line px-4 py-3 font-semibold">{title}</h2>}
      {children}
    </section>
  );
}

export function Table({ head, children, empty }: { head: string[]; children: ReactNode[]; empty: string }) {
  if (children.length === 0) return <p className="px-4 py-10 text-center text-soft">{empty}</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left">
        <thead>
          <tr className="border-b border-line text-xs text-soft">
            {head.map((h, i) => (
              <th key={i} className="px-4 py-2.5 font-medium whitespace-nowrap">
                {h || <span className="sr-only">Actions</span>}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line">{children}</tbody>
      </table>
    </div>
  );
}

export const Cell = ({ children, className = "" }: { children?: ReactNode; className?: string }) => (
  <td className={`px-4 py-2.5 align-middle ${className}`}>{children}</td>
);

export function Dialog({ title, onClose, children, side = false }: { title: string; onClose: () => void; children: ReactNode; side?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onClose={onClose}
      onCancel={(e) => e.target !== ref.current && e.stopPropagation()}
      className={`border-line bg-panel p-0 shadow-xl ${side ? "mr-0 ml-auto h-dvh max-h-none w-full max-w-xl border-l" : "m-auto max-h-[90dvh] w-full max-w-xl rounded-lg border"}`}
    >
      <div className="sticky top-0 z-10 flex items-center justify-between border-b border-line bg-panel px-5 py-3">
        <h2 className="text-base font-semibold">{title}</h2>
        <IconButton label="Close" onClick={() => ref.current?.close()}>
          <X size={18} />
        </IconButton>
      </div>
      <div className="p-5">{children}</div>
    </dialog>
  );
}

export function bytes(n: number) {
  const units = ["B", "kB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000;
    i++;
  }
  return `${i === 0 ? n : n.toFixed(1)} ${units[i]}`;
}

export function duration(seconds: number) {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return d > 0 ? `${d} d ${h} h` : h > 0 ? `${h} h ${m} min` : `${m} min`;
}

export const when = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
