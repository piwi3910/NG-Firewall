import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronRight, ExternalLink } from "lucide-react";
import { useState } from "react";
import { client, home, take } from "./api";
import type { components } from "./schema";
import { Button, Dialog, Notice, Tag } from "./ui";

type Release = components["schemas"]["Release"];

const date = (day: string) => new Date(`${day}T12:00:00`).toLocaleDateString(undefined, { dateStyle: "long" });

/** What each version brought. Everything that is new is open, and otherwise the first one. */
function Releases({ releases }: { releases: Release[] }) {
  return (
    <div className="divide-y divide-line">
      {releases.map((r, i) => (
        <details key={r.version} open={i === 0 || r.new} className="group py-4 first:pt-0 last:pb-0">
          <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1">
            <ChevronRight size={16} aria-hidden className="text-soft transition-transform group-open:rotate-90" />
            <strong>Version {r.version}</strong>
            <span className="text-sm text-soft">{r.date && date(r.date)}</span>
            {r.new && <Tag tone="good">new for you</Tag>}
          </summary>
          <div className="mt-3 space-y-3 pl-7 text-sm">
            {r.text && <p className="whitespace-pre-line">{r.text}</p>}
            {r.changes.length > 0 && (
              <ul className="list-disc space-y-1 pl-5">
                {r.changes.map((c) => (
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
            )}
            <a href={r.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 text-link">
              Version {r.version} on GitHub <ExternalLink size={13} aria-hidden />
            </a>
          </div>
        </details>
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
      {log.data && <Releases releases={log.data.releases} />}
    </Dialog>
  );
}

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
      const news = l.releases.filter((r) => r.new);
      // Nothing to read. From here on, the next update is what is new.
      if (!news.length && l.seen !== l.version) await take(home.PUT("/changelog/seen")).catch(() => {});
      return { version: l.version, news };
    },
    staleTime: Number.POSITIVE_INFINITY,
  });
  if (closed || !log.data?.news.length) return null;
  const close = () => {
    setClosed(true);
    saw.mutate(undefined, { onSuccess: () => cache.setQueryData(key, { version: log.data.version, news: [] }) });
  };
  return (
    <Dialog wide title={`The firewall was updated to version ${log.data.version}`} onClose={close}>
      <Releases releases={log.data.news} />
      <div className="mt-6 flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-soft">You find this again on System › Updates, under What is new.</p>
        <Button look="main" onClick={close}>
          Continue
        </Button>
      </div>
    </Dialog>
  );
}
