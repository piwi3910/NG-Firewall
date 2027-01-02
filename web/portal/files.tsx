import { Download, File as FileIcon, Folder, FolderPlus, Link2, Pencil, RefreshCw, Trash2, Upload } from "lucide-react";
import { type DragEvent, type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { socketAt } from "../src/vnc";
import { type App, Warning } from "./parts";

type Entry = { name: string; folder?: boolean; link?: boolean; size: number; changed: string };
type Listing = { path: string; entries: Entry[]; more?: number };
type Copy = { id: number; file: File; to: string; done: number; state: "copies" | "ready" | "exists" | string; stop?: () => void };
/** A question in the line of an entry, or for a new folder when there is none. */
type Asked = { what: "rename" | "delete"; entry: Entry } | { what: "folder" };

const join = (folder: string, name: string) => `${folder === "/" ? "" : folder}/${name}`;
const lost = "The connection to the server is closed.";

function bytes(n: number) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  for (; n >= 1000 && i < units.length - 1; i++) n /= 1000;
  return `${i && n < 10 ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
}

/** The connection to the files of a server. It lasts as long as the page shows them. */
function useServer(app: App) {
  const [open, setOpen] = useState<{ key: string; home: string }>();
  const [state, setState] = useState("Opening…");
  const [ended, setEnded] = useState(false);
  const [round, setRound] = useState(0);
  useEffect(() => {
    setOpen(undefined);
    setState("Opening…");
    setEnded(false);
    let gone = false;
    let text = "";
    const socket = new WebSocket(socketAt(`/api/files?${new URLSearchParams({ name: app.name })}`));
    socket.onmessage = (e: MessageEvent<string>) => {
      const m = JSON.parse(e.data) as { text?: string; key?: string; home?: string };
      if (m.key) setOpen({ key: m.key, home: m.home ?? "/" });
      else if (m.text) setState((text = m.text));
    };
    socket.onclose = (e) => {
      if (gone) return;
      setOpen(undefined);
      setEnded(true);
      setState(e.reason || text || lost);
    };
    return () => {
      gone = true;
      socket.close();
    };
  }, [app.name, round]);
  return { open, state, ended, again: () => setRound((n) => n + 1) };
}

/** Files of a server, to look through and to copy in both directions. */
export function Files({ app }: { app: App }) {
  const { open, state, ended, again } = useServer(app);
  const [at, setAt] = useState("");
  const [list, setList] = useState<Listing>();
  const [error, setError] = useState("");
  const [asked, setAsked] = useState<Asked>();
  const [copies, setCopies] = useState<Copy[]>([]);
  const [over, setOver] = useState(false);
  const pick = useRef<HTMLInputElement>(null);
  const next = useRef(0);
  const key = open?.key;
  const address = useCallback((path: string, part = "", more = "") => `/api/files/${key}${part}?${more}path=${encodeURIComponent(path)}`, [key]);

  const ask = useCallback(async (input: string, init?: RequestInit) => {
    const r = await fetch(input, { redirect: "error", ...init }).catch(() => undefined);
    if (r?.ok) return r;
    const said = (await r?.json().catch(() => undefined)) as { message?: string } | undefined;
    throw new Error(said?.message ?? "The firewall does not answer. Try again.");
  }, []);
  const load = useCallback(
    async (path: string) => {
      try {
        const l = (await (await ask(address(path))).json()) as Listing;
        setList(l);
        setAt(l.path);
        setError("");
      } catch (e) {
        setError((e as Error).message);
      }
    },
    [address, ask],
  );
  useEffect(() => {
    if (open) void load(at || open.home);
    // Only for a new connection. Other changes of the folder load it themselves.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const go = (path: string) => {
    setAsked(undefined);
    void load(path);
  };
  const change = async (path: string, body: { do: string; to?: string }) => {
    try {
      await ask(address(path), { method: "POST", body: JSON.stringify(body) });
      setAsked(undefined);
      await load(at);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const set = (id: number, x: Partial<Copy>) => setCopies((all) => all.map((c) => (c.id === id ? { ...c, ...x } : c)));
  const copy = (c: Copy, replace = false) => {
    const r = new XMLHttpRequest(); // fetch does not say how far it is
    r.open("PUT", address(join(c.to, c.file.name), "/content", replace ? "replace=1&" : ""));
    r.upload.onprogress = (e) => set(c.id, { done: e.loaded / (e.total || 1) });
    r.onload = () => {
      if (r.status === 204) {
        set(c.id, { state: "ready", done: 1 });
        setAt((now) => {
          if (now === c.to) void load(now);
          return now;
        });
        return;
      }
      let said = "The server refuses this.";
      try {
        said = (JSON.parse(r.responseText) as { message: string }).message;
      } catch {
        // the proxy answered
      }
      set(c.id, { state: r.status === 409 && !replace ? "exists" : said });
    };
    r.onerror = () => set(c.id, { state: lost });
    r.onabort = () => setCopies((all) => all.filter((x) => x.id !== c.id));
    set(c.id, { state: "copies", done: 0, stop: () => r.abort() });
    r.send(c.file);
  };
  const upload = (files: Iterable<File>) => {
    const more = [...files].map((file): Copy => ({ id: next.current++, file, to: at, done: 0, state: "copies" }));
    setCopies((all) => [...all.filter((c) => c.state !== "ready"), ...more]);
    more.forEach((c) => copy(c));
  };
  const drop = (e: DragEvent) => {
    e.preventDefault();
    setOver(false);
    // A folder has no contents for the browser.
    upload([...e.dataTransfer.items].filter((i) => i.kind === "file" && !i.webkitGetAsEntry()?.isDirectory).flatMap((i) => i.getAsFile() ?? []));
  };

  if (!open) return <div className="p-3">{ended ? <Warning again={again}>{state}</Warning> : <p className="text-soft">{state}</p>}</div>;
  const parts = at.split("/").filter(Boolean);
  return (
    <div
      className={`min-h-0 flex-1 overflow-auto p-3 md:p-4 ${over ? "bg-hover" : ""}`}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={drop}
    >
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <nav aria-label="Folder" className="flex min-w-0 flex-1 flex-wrap items-center font-mono text-sm">
          <button type="button" className="az-btn az-btn--ghost" onClick={() => go("/")}>
            /
          </button>
          {parts.map((p, n) => (
            <button key={n} type="button" className="az-btn az-btn--ghost" aria-current={n === parts.length - 1 ? "location" : undefined} onClick={() => go(`/${parts.slice(0, n + 1).join("/")}`)}>
              {p}
              {n < parts.length - 1 && " /"}
            </button>
          ))}
        </nav>
        <button type="button" className="az-iconbtn" aria-label="Refresh" title="Refresh" onClick={() => go(at)}>
          <RefreshCw size={16} />
        </button>
        <button type="button" className="az-btn az-btn--secondary" onClick={() => setAsked({ what: "folder" })}>
          <FolderPlus size={16} aria-hidden /> New folder
        </button>
        <button type="button" className="az-btn az-btn--primary" onClick={() => pick.current?.click()}>
          <Upload size={16} aria-hidden /> Upload
        </button>
        <input
          ref={pick}
          type="file"
          multiple
          hidden
          onChange={(e) => {
            upload(e.target.files ?? []);
            e.target.value = "";
          }}
        />
      </div>
      {error && (
        <div className="mb-3">
          <Warning>{error}</Warning>
        </div>
      )}
      {copies.length > 0 && (
        <ul aria-label="Uploads" className="mb-3 space-y-2 rounded-lg border border-line bg-panel p-3 text-sm">
          {copies.map((c) => (
            <li key={c.id} className="flex flex-wrap items-center gap-3">
              <span className="min-w-0 flex-1 truncate">{c.file.name}</span>
              {c.state === "copies" ? (
                <>
                  <progress className="w-40" value={c.done} aria-label={`Upload of ${c.file.name}`} />
                  <button type="button" className="az-btn az-btn--ghost" onClick={c.stop}>
                    Cancel
                  </button>
                </>
              ) : (
                <>
                  <span className={c.state === "ready" ? "text-soft" : "text-warn"}>{c.state === "ready" ? "Uploaded" : c.state === "exists" ? "This name exists already." : c.state}</span>
                  {c.state === "exists" && (
                    <button type="button" className="az-btn az-btn--secondary" onClick={() => copy(c, true)}>
                      Replace
                    </button>
                  )}
                  <button type="button" className="az-btn az-btn--ghost" onClick={() => setCopies((all) => all.filter((x) => x.id !== c.id))}>
                    Dismiss
                  </button>
                </>
              )}
            </li>
          ))}
        </ul>
      )}
      <div className="overflow-hidden rounded-lg border border-line bg-panel">
        <table className="w-full text-sm">
          <thead className="border-b border-line text-left text-soft">
            <tr>
              <th className="px-3 py-2 font-medium">Name</th>
              <th className="px-3 py-2 text-right font-medium">Size</th>
              <th className="px-3 py-2 font-medium max-sm:hidden">Modified</th>
              <th>
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {asked?.what === "folder" && (
              <tr>
                <td colSpan={4} className="px-3 py-1.5">
                  <NameForm label="New folder" value="" onCancel={() => setAsked(undefined)} onName={(n) => void change(join(at, n), { do: "folder" })} />
                </td>
              </tr>
            )}
            {list?.entries.map((e) => {
              const path = join(at, e.name);
              const Icon = e.folder ? Folder : e.link ? Link2 : FileIcon;
              const question = asked?.what !== "folder" && asked?.entry === e ? asked.what : undefined;
              return (
                <tr key={e.name} className="hover:bg-hover">
                  <td className="max-w-0 px-3 py-1.5" width="99%">
                    {question === "rename" ? (
                      <NameForm label="Rename" value={e.name} onCancel={() => setAsked(undefined)} onName={(n) => void change(path, { do: "rename", to: join(at, n) })} />
                    ) : e.folder ? (
                      <button type="button" className="flex max-w-full items-center gap-2 text-left text-link" onClick={() => go(path)}>
                        <Icon size={16} aria-hidden className="shrink-0" /> <span className="truncate">{e.name}</span>
                      </button>
                    ) : (
                      <span className="flex items-center gap-2">
                        <Icon size={16} aria-hidden className="shrink-0 text-soft" /> <span className="truncate">{e.name}</span>
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-1.5 text-right whitespace-nowrap text-ink-2">{e.folder ? "" : bytes(e.size)}</td>
                  <td className="px-3 py-1.5 whitespace-nowrap text-ink-2 max-sm:hidden">{new Date(e.changed).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}</td>
                  <td className="px-2 py-1 text-right whitespace-nowrap">
                    {question === "delete" ? (
                      <span className="inline-flex gap-2">
                        <button type="button" autoFocus className="az-btn az-btn--danger" onClick={() => void change(path, { do: "delete" })}>
                          Delete
                        </button>
                        <button type="button" className="az-btn az-btn--ghost" onClick={() => setAsked(undefined)}>
                          Cancel
                        </button>
                      </span>
                    ) : (
                      <>
                        {!e.folder && (
                          <a href={address(path, "/content")} download={e.name} className="az-iconbtn inline-grid" aria-label={`Download ${e.name}`} title="Download">
                            <Download size={16} />
                          </a>
                        )}
                        <button type="button" className="az-iconbtn" aria-label={`Rename ${e.name}`} title="Rename" onClick={() => setAsked({ what: "rename", entry: e })}>
                          <Pencil size={16} />
                        </button>
                        <button type="button" className="az-iconbtn" aria-label={`Delete ${e.name}`} title="Delete" onClick={() => setAsked({ what: "delete", entry: e })}>
                          <Trash2 size={16} />
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {list && !list.entries.length && <p className="p-4 text-sm text-soft">This folder is empty. Drop files here to upload them.</p>}
        {!!list?.more && <p className="p-4 text-sm text-soft">{list.more} more are not shown.</p>}
      </div>
    </div>
  );
}

function NameForm({ label, value, onName, onCancel }: { label: string; value: string; onName: (name: string) => void; onCancel: () => void }) {
  const send = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const name = String(new FormData(e.currentTarget).get("name"));
    if (name && name !== value) onName(name);
    else onCancel();
  };
  return (
    <form onSubmit={send} className="flex gap-2">
      <input name="name" aria-label={label} placeholder={label} defaultValue={value} required pattern="(?!\.{1,2}$)[^\/]+" title="A name without /" autoFocus autoComplete="off" spellCheck={false} className="az-input min-w-0 flex-1" onKeyDown={(e) => e.key === "Escape" && onCancel()} />
      <button type="submit" className="az-btn az-btn--primary">
        Save
      </button>
      <button type="button" className="az-btn az-btn--ghost" onClick={onCancel}>
        Cancel
      </button>
    </form>
  );
}
