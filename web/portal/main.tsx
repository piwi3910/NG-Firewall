import { ArrowLeft, ExternalLink, FolderOpen, Globe, KeyRound, LogOut, Monitor, Moon, Search, SquareTerminal, Sun, UserRound } from "lucide-react";
import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "../src/index.css";
import { applyTheme, useTheme } from "../src/theme";
import { Code } from "./code";
import { Desktop } from "./desktop";
import { Files } from "./files";
import { type App, Warning } from "./parts";
import { Screen } from "./screen";
import { Joined, Shell } from "./shell";

type Page = { title: string; user: string; until: string; apps: App[]; ssh?: boolean };

const kinds = {
  website: { icon: Globe, text: "Website" },
  ssh: { icon: SquareTerminal, text: "Terminal" },
  vnc: { icon: Monitor, text: "Screen" },
  rdp: { icon: Monitor, text: "Remote desktop" },
};

/** What the user may open. It looks again now and then, because an administrator can change it. */
function usePage() {
  const [page, setPage] = useState<Page>();
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try {
      const r = await fetch("/api/page", { headers: { Accept: "application/json" }, redirect: "error" });
      // The session is over. The firewall asks for a sign-in when the page loads again.
      if (r.status === 401 || r.status === 403) return window.location.reload();
      if (!r.ok) throw new Error();
      setPage((await r.json()) as Page);
      setError("");
    } catch {
      setError("The firewall does not answer. This page tries again by itself.");
    }
  }, []);
  useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 30_000);
    return () => clearInterval(t);
  }, [load]);
  return { page, error };
}

/** The part of the address after #, such as ssh/web, so that a terminal can have its own window. */
function useHash() {
  const [hash, setHash] = useState(window.location.hash.slice(1));
  useEffect(() => {
    const change = () => setHash(window.location.hash.slice(1));
    window.addEventListener("hashchange", change);
    return () => window.removeEventListener("hashchange", change);
  }, []);
  return hash;
}

const placeOf = (a: App) => `${a.kind}/${encodeURIComponent(a.name)}`;

function Head({ page }: { page: Page }) {
  const { theme, toggle } = useTheme();
  return (
    <header className="border-b border-line bg-panel">
      <div className="mx-auto flex w-full max-w-6xl items-center gap-3 px-4 py-3 md:px-6">
        <img src="/logo.webp" alt="" className="h-9 w-auto" />
        <h1 className="min-w-0 flex-1 truncate font-display text-lg font-semibold">{page.title}</h1>
        <button type="button" className="az-iconbtn" onClick={toggle} aria-label={theme === "dark" ? "Use light colours" : "Use dark colours"} title={theme === "dark" ? "Light" : "Dark"}>
          {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
        </button>
        {page.ssh && (
          <a href="/?ssh" className="az-iconbtn" aria-label="Sign in to SSH with a code" title="Sign in to SSH with a code">
            <KeyRound size={16} />
          </a>
        )}
        <a href="/.ngfw/account" className="az-btn az-btn--ghost max-w-44" title="Your account">
          <UserRound size={16} aria-hidden /> <span className="sr-only">Your account:</span> <span className="truncate max-sm:sr-only">{page.user}</span>
        </a>
        <form method="post" action="/.ngfw/sign-out">
          <button type="submit" className="az-iconbtn" aria-label="Sign out" title="Sign out">
            <LogOut size={16} />
          </button>
        </form>
      </div>
    </header>
  );
}

function Tile({ app }: { app: App }) {
  const kind = kinds[app.kind];
  const site = app.kind === "website";
  return (
    <a
      href={site ? app.link : `#${placeOf(app)}`}
      {...(site ? { target: "_blank", rel: "noopener noreferrer" } : {})}
      className="group flex h-full items-start gap-4 rounded-lg border border-line bg-panel p-4 transition-colors hover:border-line-strong hover:bg-hover"
    >
      <span className="grid size-10 shrink-0 place-items-center rounded-md border border-line bg-raised text-accent">
        <kind.icon size={20} aria-hidden />
      </span>
      <span className="min-w-0 flex-1">
        <span className="block font-medium break-words text-ink">{app.label}</span>
        {app.description && <span className="mt-0.5 line-clamp-2 block text-sm break-words text-ink-2">{app.description}</span>}
        <span className="mt-1 block text-xs text-soft">{app.kind === "ssh" && app.files ? "Terminal and files" : kind.text}</span>
      </span>
      {site && <ExternalLink size={14} role="img" aria-label="Opens in a new tab" className="mt-1 shrink-0 text-soft" />}
    </a>
  );
}

function Apps({ page }: { page: Page }) {
  const [words, setWords] = useState("");
  const shown = page.apps.filter((a) => `${a.label} ${a.description ?? ""} ${kinds[a.kind].text}`.toLowerCase().includes(words.trim().toLowerCase()));
  return (
    <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 md:px-6">
      {page.apps.length > 6 && (
        <label className="relative mb-5 block max-w-sm">
          <span className="sr-only">Search</span>
          <Search size={16} aria-hidden className="absolute top-1/2 left-3 -translate-y-1/2 text-soft" />
          <input type="search" className="az-input w-full pl-9!" placeholder="Search" value={words} onChange={(e) => setWords(e.target.value)} />
        </label>
      )}
      {shown.length > 0 ? (
        <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {shown.map((a) => (
            <li key={placeOf(a)}>
              <Tile app={a} />
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-soft">{page.apps.length ? "Nothing has this name." : "There is nothing here for you yet. Ask an administrator of the firewall."}</p>
      )}
      <p className="mt-8 text-xs text-soft">You stay signed in until {new Date(page.until).toLocaleString(undefined, { weekday: "long", hour: "2-digit", minute: "2-digit" })}.</p>
    </main>
  );
}

const leave = () => (window.location.hash = "");

function Opened({ app }: { app: App }) {
  // Both stay open, so that a look at the files does not end the terminal.
  const [files, setFiles] = useState<boolean>();
  return (
    <div className="flex h-dvh flex-col">
      <div className="flex items-center gap-2 border-b border-line bg-panel px-3 py-2">
        <a href="#" className="az-btn az-btn--ghost">
          <ArrowLeft size={16} aria-hidden /> Back
        </a>
        <h1 className="min-w-0 flex-1 truncate font-medium">{app.label}</h1>
        {app.kind === "ssh" && app.files && (
          <button type="button" className="az-btn az-btn--secondary" onClick={() => setFiles(!files)}>
            {files ? <SquareTerminal size={16} aria-hidden /> : <FolderOpen size={16} aria-hidden />} {files ? "Terminal" : "Files"}
          </button>
        )}
        <a href={`#${placeOf(app)}`} target="_blank" rel="noopener noreferrer" className="az-iconbtn" aria-label="Open another one in a new tab" title="Open another one in a new tab">
          <ExternalLink size={16} />
        </a>
      </div>
      {app.kind === "vnc" && <Screen app={app} />}
      {app.kind === "rdp" && <Desktop app={app} />}
      {app.kind === "ssh" && (
        <div className={files ? "hidden" : "flex min-h-0 flex-1 flex-col"}>
          <Shell app={app} onExit={leave} />
        </div>
      )}
      {files !== undefined && (
        <div className={files ? "flex min-h-0 flex-1 flex-col" : "hidden"}>
          <Files app={app} />
        </div>
      )}
    </div>
  );
}

function Portal() {
  const { page, error } = usePage();
  const hash = useHash();
  const query = new URLSearchParams(window.location.search);
  const key = query.get("join");
  const app = page?.apps.find((a) => a.kind !== "website" && placeOf(a) === hash);
  const title = [app?.label, page?.title ?? "Portal"].filter(Boolean).join(" · ");
  useEffect(() => void (document.title = title), [title]);
  if (!page) return <div className="p-6">{error ? <Warning>{error}</Warning> : <p className="text-soft">Loading…</p>}</div>;
  if (key) return <Joined at={key} />;
  if (app) return <Opened key={hash} app={app} />;
  return (
    <div className="flex min-h-dvh flex-col">
      <Head page={page} />
      {error && (
        <div className="mx-auto w-full max-w-6xl px-4 pt-4 md:px-6">
          <Warning>{error}</Warning>
        </div>
      )}
      {query.has("ssh") ? <Code user={page.user} /> : <Apps page={page} />}
    </div>
  );
}

applyTheme();
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Portal />
  </StrictMode>,
);
