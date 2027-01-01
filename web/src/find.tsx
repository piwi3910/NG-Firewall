import { useQuery } from "@tanstack/react-query";
import { List, type LucideIcon, Search, Smartphone } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { client, take, textOf, useCards, useDraft } from "./api";
import { live } from "./scope";
import { mapPage } from "./pages/found";
import { logPage, word } from "./search";

export type Place = { to: string; label: string; icon: LucideIcon; group: string; /** Other words for it, and settings on the page. */ words?: string; of?: string[]; /** What it does instead of leading to a page. */ run?: () => void };
type Found = { key: string; icon: LucideIcon; label: string; about: string; to: string; run?: () => void };

/** Lists that people know by name. The key is what names an entry. */
const listed = (v: unknown): v is Record<string, unknown>[] => Array.isArray(v) && v.length > 0 && typeof v[0] === "object";
const nameOf = (x: Record<string, unknown>) => String(x.name ?? x.hostname ?? x.destination ?? x.username ?? x.interface ?? "");

/** All words must be in the text. Those at the beginning of the name count most. */
function rank(words: string[], label: string, more: string) {
  const [l, m] = [label.toLowerCase(), more.toLowerCase()];
  let n = 0;
  for (const w of words) {
    if (l === w) n += 8;
    else if (l.startsWith(w)) n += 5;
    else if (l.includes(` ${w}`)) n += 4;
    else if (l.includes(w)) n += 3;
    else if (` ${m} `.includes(` ${w} `)) n += 2;
    else if (m.includes(w)) n += 1;
    else return 0;
  }
  return n;
}

/** Finds pages, settings, entries of the configuration and devices. */
export function Find({ places, recent, onClose }: { places: Place[]; /** Where one was of late, shown before anything is typed. */ recent: string[]; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const go = useNavigate();
  const draft = useDraft();
  const devices = useQuery({ queryKey: ["devices"], queryFn: () => take(client.GET("/status/devices")), enabled: live });
  const cardOf = useCards();
  const [text, setText] = useState("");
  const [at, setAt] = useState(0);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  const typed = text.trim().toLowerCase();
  const words = typed.split(/\s+/).filter(Boolean);
  const found: (Found & { n: number })[] = [];
  for (const p of places) {
    const n = words.length ? rank(words, p.label, `${p.group} ${p.words ?? ""}`) : 1;
    const late = words.length ? -1 : recent.indexOf(p.to);
    if (n) found.push({ n: n + 0.5 + (late < 0 ? 0 : 10 - late), key: p.to, icon: p.icon, label: p.label, about: late < 0 ? p.group : `${p.group} · opened before`, to: p.to, run: p.run });
  }
  if (words.length && draft.data) {
    const config = draft.data.config as unknown as Record<string, unknown>;
    for (const p of places)
      // Interfaces belong to one firewall, so their page does not say `of`, which offers them in shared settings.
      for (const section of p.to === "/interfaces" ? ["interfaces"] : (p.of ?? [])) {
        const list = config[section];
        if (!listed(list)) continue;
        for (const x of list) {
          const name = nameOf(x);
          const card = section === "interfaces" ? cardOf(name) : undefined;
          const n = name && rank(words, name, `${textOf(x)} ${card ?? ""}`);
          if (n) found.push({ n, key: `${section}:${name}`, icon: p.icon, label: name, about: [p.label, card, x.description].filter(Boolean).join(" · "), to: `${p.to}?${new URLSearchParams({ open: `${section}:${name}` })}` });
        }
      }
    for (const d of devices.data ?? []) {
      const label = d.name ?? d.hostname ?? d.addresses[0] ?? d.mac ?? "";
      const n = rank(words, label, [d.mac, d.user, ...d.addresses].join(" "));
      if (n && d.addresses[0]) found.push({ n: n - 0.5, key: `device ${d.mac ?? label}`, icon: Smartphone, label, about: `Device at ${d.addresses.join(", ")}: ${d.connected === false ? "show in the log" : "follow its traffic"}`, to: d.connected === false ? logPage(word("address", d.addresses[0])) : mapPage(d) });
    }
  }
  found.sort((a, b) => b.n - a.n);
  const shown: Found[] = found.slice(0, words.length ? 12 : 90);
  if (words.length && live) shown.push({ key: "log", icon: List, label: `Search the log for “${text.trim()}”`, about: "Log", to: logPage(text.trim()) });
  const now = Math.min(at, shown.length - 1);
  useEffect(() => {
    ref.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
  });
  const open = (f?: Found) => {
    if (!f) return;
    onClose();
    if (f.run) f.run();
    else void go(f.to);
  };
  return (
    <dialog ref={ref} aria-label="Search" onClose={onClose} onClick={(e) => e.target === ref.current && onClose()} className="az-modal mx-auto mt-[12vh] w-full max-w-[min(640px,calc(100vw-24px))] p-0 not-open:hidden">
      <div className="flex items-center gap-3 border-b border-line px-4">
        <Search size={17} aria-hidden className="shrink-0 text-soft" />
        <input
          autoFocus
          role="combobox"
          aria-expanded
          aria-controls="found"
          aria-activedescendant={shown[now] ? `found-${now}` : undefined}
          aria-label="Search pages, settings, objects and devices"
          className="w-full bg-transparent py-3.5 text-base outline-none placeholder:text-soft"
          placeholder="A page, a setting, an object, an address or a device"
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            setAt(0);
          }}
          onKeyDown={(e) => {
            const d = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
            if (d) {
              e.preventDefault();
              setAt((now + d + shown.length) % Math.max(1, shown.length));
            } else if (e.key === "Enter") {
              e.preventDefault();
              open(shown[now]);
            }
          }}
        />
      </div>
      <ul id="found" role="listbox" aria-label="Found" className="max-h-[50vh] overflow-y-auto p-1.5">
        {shown.map((f, i) => (
          <li key={f.key} id={`found-${i}`} role="option" aria-selected={i === now} className={`flex cursor-pointer items-center gap-3 rounded-md px-3 py-2 ${i === now ? "bg-hover" : ""}`} onPointerMove={() => i !== now && setAt(i)} onClick={() => open(f)}>
            <f.icon size={15} aria-hidden className="shrink-0 text-soft" />
            <span className="min-w-0 truncate text-ink">{f.label}</span>
            <span className="ml-auto max-w-[55%] shrink-0 truncate text-xs text-soft">{f.about}</span>
          </li>
        ))}
      </ul>
    </dialog>
  );
}
