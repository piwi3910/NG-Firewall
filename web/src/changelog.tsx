import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronRight, ExternalLink } from "lucide-react";
import { type ReactNode, useState } from "react";
import { client, home, take } from "./api";
import type { components } from "./schema";
import { Button, Dialog, Notice, Tag, when } from "./ui";

type Changelog = components["schemas"]["Changelog"];
type Release = components["schemas"]["Release"];
type Module = components["schemas"]["ModuleChanges"];

const date = (day: string) => new Date(`${day}T12:00:00`).toLocaleDateString(undefined, { dateStyle: "long" });

function Entry({ title, day, fresh, open, children }: { title: string; day: string; fresh: boolean; open: boolean; children: ReactNode }) {
  return (
    <details open={open} className="group py-4 first:pt-0 last:pb-0">
      <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1">
        <ChevronRight size={16} aria-hidden className="text-soft transition-transform group-open:rotate-90" />
        <strong>{title}</strong>
        <span className="text-sm text-soft">{day}</span>
        {fresh && <Tag tone="good">new for you</Tag>}
      </summary>
      <div className="mt-3 space-y-3 pl-7 text-sm">{children}</div>
    </details>
  );
}

function Changes({ list }: { list: { text: string; url?: string }[] }) {
  if (!list.length) return null;
  return (
    <ul className="list-disc space-y-1 pl-5">
      {list.map((c) => (
        <li key={c.url ?? c.text}>
          {c.text}{" "}
          {c.url && (
            <a href={c.url} target="_blank" rel="noreferrer" className="whitespace-nowrap text-link" aria-label={`${c.text}, on GitHub`}>
              #{c.url.split("/").pop()}
            </a>
          )}
        </li>
      ))}
    </ul>
  );
}

function GitHub({ url, children }: { url: string; children: ReactNode }) {
  return (
    <a href={url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 text-link">
      {children} on GitHub <ExternalLink size={13} aria-hidden />
    </a>
  );
}

/** What each version brought. Everything that is new is open, and otherwise the first one. */
function Releases({ releases }: { releases: Release[] }) {
  return (
    <div className="divide-y divide-line">
      {releases.map((r, i) => (
        <Entry key={r.version} title={`Version ${r.version}`} day={r.date && date(r.date)} fresh={r.new} open={i === 0 || r.new}>
          {r.text && <p className="whitespace-pre-line">{r.text}</p>}
          <Changes list={r.changes} />
          <GitHub url={r.url}>Version {r.version}</GitHub>
        </Entry>
      ))}
    </div>
  );
}

/** The same for our own programs in modules. They have no numbered versions, so each is one list. */
function Modules({ modules, open }: { modules: Module[]; open: boolean }) {
  return (
    <div className="divide-y divide-line">
      {modules.map((m) => (
        <Entry key={m.name} title={m.title} day={`version ${m.version}, ${when(m.time)}`} fresh={m.changes.some((c) => c.new)} open={open}>
          <Changes list={m.changes} />
          <GitHub url={m.url}>All changes of this module</GitHub>
        </Entry>
      ))}
    </div>
  );
}

/** Every version up to the one that runs. */
export function ChangelogDialog({ onClose }: { onClose: () => void }) {
  const log = useQuery({ queryKey: ["changelog", "all"], queryFn: () => take(client.GET("/changelog")) });
  return (
    <Dialog wide title="What is new" onClose={onClose}>
      {log.error && <Notice tone="bad">{log.error.message}</Notice>}
      {log.data?.releases.length === 0 && <p className="text-sm text-soft">This version came without a list of changes.</p>}
      {log.data && log.data.modules.length > 0 && (
        <section className="mb-4">
          <h3 className="mb-3 text-sm font-semibold text-soft">Modules</h3>
          <Modules modules={log.data.modules} open={false} />
        </section>
      )}
      {log.data && log.data.releases.length > 0 && (
        <section>
          <h3 className="mb-3 text-sm font-semibold text-soft">Kuvryn Guard</h3>
          <Releases releases={log.data.releases} />
        </section>
      )}
    </Dialog>
  );
}

/** What of it is new to the person who reads it. */
const newIn = (l: Changelog) => ({
  version: l.version,
  releases: l.releases.filter((r) => r.new),
  modules: l.modules.map((m) => ({ ...m, changes: m.changes.filter((c) => c.new) })).filter((m) => m.changes.length > 0),
});

/** Shows what an update brought, once to each person, the first time they open the web interface after it. */
export function News() {
  const cache = useQueryClient();
  const key = ["changelog", "new"];
  const [closed, setClosed] = useState(false);
  const saw = useMutation({ mutationFn: async () => void (await take(home.PUT("/changelog/seen"))) });
  const log = useQuery({
    queryKey: key,
    queryFn: async () => {
      const l = await take(home.GET("/changelog"));
      const news = newIn(l);
      // Nothing to read. From here on, the next update is what is new.
      if (!news.releases.length && !news.modules.length && (l.seen !== l.version || l.modules.some((m) => !m.seen))) await take(home.PUT("/changelog/seen")).catch(() => {});
      return news;
    },
    staleTime: Number.POSITIVE_INFINITY,
  });
  const news = log.data;
  if (closed || !news || (!news.releases.length && !news.modules.length)) return null;
  const close = () => {
    setClosed(true);
    saw.mutate(undefined, { onSuccess: () => cache.setQueryData(key, { ...news, releases: [], modules: [] }) });
  };
  const title = news.releases.length ? `The firewall was updated to version ${news.version}` : news.modules.length === 1 ? `${news.modules[0]?.title} was updated` : "Modules were updated";
  return (
    <Dialog wide title={title} onClose={close}>
      <div className="divide-y divide-line">
        {news.releases.length > 0 && (
          <div className={news.modules.length ? "pb-4" : ""}>
            <Releases releases={news.releases} />
          </div>
        )}
        {news.modules.length > 0 && (
          <div className={news.releases.length ? "pt-4" : ""}>
            <Modules modules={news.modules} open />
          </div>
        )}
      </div>
      <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-soft">You find this again on System › Updates, under What is new.</p>
        <Button look="main" onClick={close}>
          Continue
        </Button>
      </div>
    </Dialog>
  );
}
