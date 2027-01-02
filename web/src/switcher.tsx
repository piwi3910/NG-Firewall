import { Building2, ChevronsUpDown, ExternalLink, FileStack, Layers2, Search, Server, Settings, Waypoints } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { Link, useLocation } from "react-router";
import { useCluster, useStatus, useWholeDraft } from "./api";
import { useServer, useShared } from "./central";
import { openAt } from "./policy";
import { enter, type Scope, scope } from "./scope";
import { webOrigin } from "./webport";

const Dot = ({ up }: { up?: boolean }) => <span aria-hidden className={`size-2 shrink-0 rounded-full ${up === undefined ? "bg-line-strong" : up ? "bg-good" : "bg-bad"}`} />;

const look = (on: boolean) => `flex w-full items-center gap-2.5 rounded-sm px-2.5 py-1.5 text-left text-sm no-underline! hover:bg-hover ${on ? "bg-[var(--az-selected-bg)]" : ""}`;

function Group({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mb-2">
      <h3 className="az-eyebrow px-2.5 pt-1 pb-1">{title}</h3>
      <ul>{children}</ul>
    </section>
  );
}

/**
 * Says which firewall the pages are about, and leads to the others: those this one
 * manages, its partners in a cluster, other sites and shared configurations. stays
 * tells whether the page that is open also exists there.
 */
export function Switcher({ name, look: mayLook, stays, slim = false }: { name: string; look: boolean; stays: (to: Scope["kind"]) => boolean; slim?: boolean }) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const ref = useRef<HTMLDivElement>(null);
  const { pathname } = useLocation();
  const own = useStatus().data?.hostname;
  const server = useServer(mayLook).data;
  const shared = useShared(mayLook && server?.role === "server").data ?? [];
  const config = useWholeDraft().data?.config;
  const cluster = useCluster().data;
  useEffect(() => setOpen(false), [pathname]);
  useEffect(() => {
    if (!open) return setSearch("");
    const away = (e: Event) => {
      if (e instanceof KeyboardEvent ? e.key === "Escape" : !ref.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", away);
    document.addEventListener("keydown", away);
    return () => {
      document.removeEventListener("pointerdown", away);
      document.removeEventListener("keydown", away);
    };
  }, [open]);

  const words = search.trim().toLowerCase();
  const has = (...text: (string | undefined)[]) => text.some((t) => t?.toLowerCase().includes(words));
  const go = (next: Scope) => enter(next, stays(next.kind) ? pathname : "/");
  const firewalls = server?.firewalls ?? [];
  const members = (cluster?.members ?? []).filter((m) => m.name !== cluster?.self);
  const addressOf = (member: string) => config?.cluster?.members?.find((m) => m.name === member)?.addresses?.[0]?.replace(/\/.*/, "");
  const sites = (config?.sdwan?.sites ?? []).filter((s) => s.name !== config?.sdwan?.name);
  const many = firewalls.length + shared.length + sites.length > 8;
  const about = scope.kind === "own" ? "This firewall" : scope.kind === "firewall" ? "Managed firewall" : "Shared configuration";
  const Icon = scope.kind === "shared" ? FileStack : Server;
  return (
    <div ref={ref} className={slim ? "self-center" : "relative"}>
      <button type="button" aria-label={`${about} ${name}. Choose another`} title={slim ? name : undefined} aria-expanded={open} disabled={!mayLook} className={`flex items-center rounded-md hover:bg-hover ${slim ? "p-0.5" : "w-full gap-2.5 px-2 py-1.5 text-left"}`} onClick={() => setOpen(!open)}>
        <img src="/logo.webp" alt="" className="size-9 shrink-0 max-md:hidden" />
        {!slim && (
          <>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm leading-tight font-semibold text-ink">{name}</span>
              <span className="flex items-center gap-1 text-[10px] text-soft">
                <Icon size={10} aria-hidden /> {about}
              </span>
            </span>
            <ChevronsUpDown size={14} aria-hidden className="shrink-0 text-soft" />
          </>
        )}
      </button>
      {open && (
        <div className={`absolute z-50 max-h-[80vh] w-[min(300px,calc(100vw-32px))] overflow-y-auto rounded-lg border border-line-strong bg-raised p-1.5 shadow-2xl ${slim ? "top-2 left-full ml-1" : "top-full left-0 mt-1"}`}>
          {many && (
            <label className="mb-1.5 flex items-center gap-2 border-b border-line px-2.5 pb-1.5">
              <Search size={13} aria-hidden className="text-soft" />
              <input autoFocus aria-label="Search firewalls and sites" className="w-full bg-transparent py-1 text-sm outline-none placeholder:text-soft" placeholder="Name of a firewall or site" value={search} onChange={(e) => setSearch(e.target.value)} />
            </label>
          )}
          {has(own, "this firewall") && (
            <Group title="This firewall">
              <li>
                <button type="button" aria-current={scope.kind === "own" || undefined} className={look(scope.kind === "own")} onClick={() => (scope.kind === "own" ? setOpen(false) : go({ kind: "own" }))}>
                  <Dot up />
                  <span className="min-w-0 flex-1 truncate text-ink">{scope.kind === "own" ? (own ?? name) : "The firewall you signed in to"}</span>
                </button>
              </li>
            </Group>
          )}
          {members.some((m) => has(m.name)) && (
            <Group title="Cluster">
              {members.filter((m) => has(m.name)).map((m) => {
                const at = addressOf(m.name);
                const inner = (
                  <>
                    <Dot up={m.online} />
                    <span className="min-w-0 flex-1 truncate text-ink">{m.name}</span>
                    <span className="text-xs text-soft">{!m.online ? "offline" : m.standby ? "standby" : m.inSync ? "in sync" : "not in sync"}</span>
                    {at && scope.kind === "own" ? <ExternalLink size={12} aria-hidden className="text-soft" /> : null}
                  </>
                );
                return (
                  <li key={m.name}>
                    {at && scope.kind === "own" ? (
                      <a href={webOrigin(at, config?.system.webPort) + pathname} target="_blank" rel="noreferrer" title="Opens in a new tab, with its own sign-in" className={look(false)}>
                        {inner}
                      </a>
                    ) : (
                      <Link to="/cluster" className={look(false)}>
                        {inner}
                      </Link>
                    )}
                  </li>
                );
              })}
            </Group>
          )}
          {firewalls.some((f) => has(f.name, f.hostname, f.address)) && (
            <Group title="Managed firewalls">
              {firewalls.filter((f) => has(f.name, f.hostname, f.address)).map((f) => {
                const here = scope.kind === "firewall" && scope.name === f.name;
                return (
                  <li key={f.name}>
                    <button type="button" aria-current={here || undefined} title={[f.hostname, f.address, f.softwareVersion].filter(Boolean).join("\n")} className={look(here)} onClick={() => (here ? setOpen(false) : go({ kind: "firewall", name: f.name }))}>
                      <Dot up={f.connected} />
                      <span className="min-w-0 flex-1 truncate text-ink">{f.name}</span>
                      <span className="text-xs text-soft">{!f.connected ? "offline" : f.fault ? "fault" : f.inSync ? f.softwareVersion : "waits for changes"}</span>
                    </button>
                  </li>
                );
              })}
            </Group>
          )}
          {sites.some((s) => has(s.name, s.description)) && (
            <Group title="Sites">
              {sites.filter((s) => has(s.name, s.description)).map((s) => (
                <li key={s.name}>
                  <Link to={openAt("/sdwan", "sdwan.sites", s.name)} className={look(false)}>
                    <Waypoints size={13} aria-hidden className="shrink-0 text-soft" />
                    <span className="min-w-0 flex-1 truncate text-ink">{s.name}</span>
                    <span className="truncate text-xs text-soft">{s.description}</span>
                  </Link>
                </li>
              ))}
            </Group>
          )}
          {shared.some((s) => has(s)) && (
            <Group title="Shared configurations">
              {shared.filter((s) => has(s)).map((s) => {
                const here = scope.kind === "shared" && scope.name === s;
                return (
                  <li key={s}>
                    <button type="button" aria-current={here || undefined} className={look(here)} onClick={() => (here ? setOpen(false) : go({ kind: "shared", name: s }))}>
                      <FileStack size={13} aria-hidden className="shrink-0 text-soft" />
                      <span className="min-w-0 flex-1 truncate text-ink">{s}</span>
                    </button>
                  </li>
                );
              })}
            </Group>
          )}
          {scope.kind !== "shared" && (
            <ul className="border-t border-line pt-1.5">
              {([["/central", "Manage several firewalls", Building2], ["/cluster", "Cluster", Layers2], ["/system", "Name and settings", Settings]] as const).map(([to, label, I]) => (
                <li key={to}>
                  <Link to={to} className={look(false)}>
                    <I size={13} aria-hidden className="shrink-0 text-soft" />
                    <span className="text-ink-2">{label}</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
