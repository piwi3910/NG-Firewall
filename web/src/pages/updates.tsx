import { useQuery } from "@tanstack/react-query";
import { Megaphone, RefreshCw, Upload } from "lucide-react";
import { type ReactNode, useRef, useState } from "react";
import { ApiError, base, client, take, useAction, useDraft, useRights } from "../api";
import type { components } from "../schema";
import { ChangelogDialog } from "../changelog";
import { choices, type Item } from "../form";
import { timeRanges } from "../policy";
import { scope } from "../scope";
import { bytes, Button, Cell, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { Section } from "./system";

type System = components["schemas"]["InstalledSystem"];
type File = components["schemas"]["UpdateFile"];
type Part = components["schemas"]["UpdatePart"];
type Source = "uploaded" | "online" | "held" | "base-os" | "module";

const states: Record<System["state"], { label: string; tone: "good" | "warn" | "bad" | "plain" }> = {
  running: { label: "running", tone: "good" },
  trial: { label: "on trial", tone: "warn" },
  ready: { label: "installed, not used yet", tone: "plain" },
  previous: { label: "previous", tone: "plain" },
  failed: { label: "did not work", tone: "bad" },
};

const channels = [
  { value: "major", label: "Major versions only, such as 3.0.0" },
  { value: "security", label: "Security fixes for the version in use" },
  { value: "nightly", label: "Everything, also nightly builds" },
];

const automatic = [
  { value: "install", label: "Install it. If it needs a restart, I do that" },
  { value: "restart", label: "Install it, and restart if it needs that" },
];

const some = (v: unknown) => Array.isArray(v) && v.length > 0;
const days = choices("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday");

const other = (partition: string) => (partition === "a" ? "b" : "a");

const looks = (i: Item) => i.disabled !== true;

const steps = {
  downloading: "Downloading",
  "backing-up": "Copying the running version to the other partition, to have a way back",
  installing: "Installing",
  checking: "The new version runs. Checking that everything still works",
  restarting: "Restarting",
};

/** Sends a large file and tells how far it is, which fetch cannot do. */
function send(file: Blob, progress: (percent: number) => void) {
  return new Promise<void>((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("PUT", `${base}/updates/file`);
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.upload.onprogress = (e) => progress(Math.round((e.loaded / e.total) * 100));
    x.onerror = () => reject(new ApiError("The upload was interrupted. Check your connection and choose the file again.", 0));
    x.onload = () => {
      if (x.status === 200) return resolve();
      let message = `The firewall answered ${x.status}`;
      try {
        message = JSON.parse(x.responseText).message ?? message;
      } catch {
        // Not from the firewall itself.
      }
      reject(new ApiError(message, x.status));
    };
    x.send(file);
  });
}

function Offer({ file, from, busy, children }: { file: File; from: string; busy: boolean; children: ReactNode }) {
  return (
    <Panel title={`Version ${file.version}`}>
      <div className="space-y-4 p-4">
        <p className="text-sm text-soft">
          {from}, made {when(file.built)}, {bytes(file.size)}
        </p>
        {file.security && <Tag tone="warn">Has security fixes</Tag>}
        {file.restart && <p className="text-sm text-soft">Needs a restart: {file.restart}</p>}
        {file.notes && <p className="text-sm whitespace-pre-line">{file.notes}</p>}
        {!busy && <div className="flex flex-wrap gap-2">{children}</div>}
      </div>
    </Panel>
  );
}

/** What an image is called without its digest, which nobody reads. */
const short = (part: Part, text: string) => (part.kind === "container" ? text.split("@")[0] : text);

/** The firewall, the base OS, modules and containers, each with its own update. */
function Parts({ parts, busy, may, onInstall }: { parts: Part[]; busy: boolean; may: (part: Part) => boolean; onInstall: (part: Part) => void }) {
  return (
    <Panel title="What is installed">
      <Table head={["Part", "Installed", "Newer", ""]} empty="Loading…">
        {parts.map((p) => (
          <tr key={`${p.kind}/${p.name}`}>
            <Cell className="min-w-52">
              <span className="font-medium">{p.title}</span>
              {p.error ? <p className="mt-1 text-xs text-bad">Looking for something newer did not work: {p.error}</p> : p.checked && <p className="mt-1 text-xs text-soft">Last looked {when(p.checked)}</p>}
            </Cell>
            <Cell className="font-mono text-xs break-all">{short(p, p.version)}</Cell>
            <Cell className="min-w-56">
              {p.newer ? (
                <div className="space-y-1.5">
                  <p className="font-mono text-xs break-all">
                    {p.kind === "container" && short(p, p.newer) === short(p, p.version) ? "Same version, newer image" : short(p, p.newer)}
                    {p.size ? `, ${bytes(p.size)}` : ""}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {p.security && <Tag tone="warn">Security fixes</Tag>}
                    <Tag>{p.restart ? "needs a restart" : { firewall: "usually no restart", "base-os": "needs a restart", module: "no restart", catalog: "no restart", container: "restarts this container" }[p.kind]}</Tag>
                  </div>
                  {p.notes && <p className="text-xs whitespace-pre-line text-soft">{p.notes}</p>}
                  {p.packages && (
                    <details className="text-xs text-soft">
                      <summary className="cursor-pointer">Show the packages</summary>
                      <ul className="mt-1 max-h-60 space-y-0.5 overflow-auto font-mono">
                        {p.packages.map((x) => (
                          <li key={x.name}>
                            {x.name} {x.from ? `${x.from} → ` : ""}
                            {x.to}
                            {x.security && " (security)"}
                          </li>
                        ))}
                      </ul>
                    </details>
                  )}
                </div>
              ) : p.ready ? null : (
                <span className="text-soft">{p.checked && !p.error ? "Up to date" : "—"}</span>
              )}
              {p.ready && <p className="mt-1.5 text-xs">{p.ready} installed on the other partition, waiting for a restart</p>}
            </Cell>
            <Cell className="text-right">
              {p.newer && (
                <Button look={p.kind === "container" ? "plain" : "main"} disabled={busy || !may(p)} aria-label={`Update ${p.title}`} onClick={() => onInstall(p)}>
                  {p.kind === "container" ? "Add to draft" : p.restart ? "Install" : "Update"}
                </Button>
              )}
            </Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

export function Updates() {
  const { manage, operate } = useRights();
  const draft = useDraft();
  const live = useQuery({ queryKey: ["updates"], queryFn: () => take(client.GET("/status/updates")), refetchInterval: 2000, enabled: scope.kind !== "shared" });
  const check = useAction(() => take(client.POST("/updates/check")));
  const install = useAction(({ source, name }: { source: Source; name?: string }) => take(client.POST("/updates/install", { body: { source, name } })));
  const container = useAction((name: string) => take(client.POST("/containers/{name}/update", { params: { path: { name } } })));
  const rest = useAction(() => take(client.POST("/updates/install", { body: { source: "uploaded", complete: true } })));
  const start = useAction((system: string) => take(client.POST("/updates/start", { body: { system } })));
  const [reading, setReading] = useState(false);
  const [percent, setPercent] = useState(0);
  const upload = useAction((f: Blob) => send(f, setPercent));
  const [chosen, setChosen] = useState<System | null>(null);
  const input = useRef<HTMLInputElement>(null);

  const settings = draft.data && (
    <Section
      look="plain"
      part={{
        key: "updates",
        title: "Channel and times",
        fields: [
          { key: "channel", label: "Channel", type: "choice", none: "Every release", options: () => channels, help: "Which versions of Kuvryn Guard this firewall gets. The base OS and modules do not depend on it" },
          { key: "checkTime", label: "Look at", placeholder: "02:00", show: (i) => looks(i) && !some(i.checkDuring), help: "Local time of the firewall. Empty means once a day at no fixed time" },
          { key: "checkDays", label: "Look on", type: "list", only: true, any: "Every day", options: days, show: (i) => looks(i) && Boolean(i.checkTime) && !some(i.checkDuring) },
          { key: "checkDuring", label: "Or look in a time range", type: "list", only: true, options: timeRanges, any: "None", show: (i) => looks(i) && !i.checkTime },
          { key: "automatic", label: "When there is a new version", type: "choice", none: "Only tell me", options: () => automatic, show: looks, help: "A version that does not work is undone by itself, and not tried again" },
          { key: "installTime", label: "Install at", placeholder: "03:30", show: (i) => looks(i) && Boolean(i.automatic) && !some(i.installDuring), help: "Local time of the firewall. Most versions need no restart. One takes one or two minutes without any connection" },
          { key: "installDays", label: "Install on", type: "list", only: true, any: "Every day", options: days, show: (i) => looks(i) && Boolean(i.automatic) && Boolean(i.installTime) && !some(i.installDuring) },
          { key: "installDuring", label: "Or install in a time range", type: "list", only: true, options: timeRanges, any: "None", show: (i) => looks(i) && Boolean(i.automatic) && !i.installTime, help: "Such as every third Friday night. Work only begins while it holds" },
          { key: "url", label: "Web address of the versions", placeholder: "Releases of Kuvryn Guard", help: "Only for a server of your own" },
          { key: "disabled", label: "Never look for new versions", type: "check" },
        ],
      }}
      config={draft.data.config}
    />
  );
  if (scope.kind === "shared") {
    return (
      <>
        <PageHead title="Updates" about="Where firewalls look for new versions of Kuvryn Guard." />
        {settings}
      </>
    );
  }
  const s = live.data;
  const job = s?.job;
  const busy = (job && !job.error) || upload.isPending || install.isPending || rest.isPending || start.isPending;
  const running = s?.systems.find((x) => x.state === "running" || x.state === "trial");
  const failed = check.error ?? container.error ?? install.error ?? rest.error ?? start.error ?? upload.error;
  const online = s?.online?.newer ? s.online : undefined;
  const held = s?.held?.newer ? s.held : undefined;
  const uploaded = s?.uploaded?.newer && s.uploaded.version !== online?.version ? s.uploaded : undefined;
  return (
    <>
      <PageHead title="Updates" about="The firewall, its base OS, its modules, the app catalogue and your containers each have updates of their own. If the firewall does not work with an update, what was there before returns by itself.">
        <Button onClick={() => setReading(true)}>
          <Megaphone size={16} /> What is new
        </Button>
        <Button disabled={!s?.supported || !operate || check.isPending || s.checking} onClick={() => check.mutate()}>
          <RefreshCw size={16} /> {check.isPending || s?.checking ? "Looking…" : "Look for updates"}
        </Button>
        {/* A central server only passes on small requests. */}
        {scope.kind === "own" && (
          <Button disabled={!s?.supported || !manage || !!busy} onClick={() => input.current?.click()}>
            <Upload size={16} /> Upload an update
          </Button>
        )}
        <input
          ref={input}
          type="file"
          accept=".update"
          aria-label="Update file"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            setPercent(0);
            if (f) upload.mutate(f);
          }}
        />
      </PageHead>
      <div className="space-y-4">
        {live.error && !(job && !job.error) && <Notice tone="bad">{live.error.message}</Notice>}
        {failed && <Notice tone="bad">{failed.message}</Notice>}
        {s && !s.supported && <Notice tone="warn">This firewall was not installed from the Kuvryn Guard image, so it cannot update itself. Update its Debian packages instead.</Notice>}
        {upload.isPending && <Notice tone="warn">{percent < 100 ? `Uploading, ${percent} %` : "Checking the update"}</Notice>}
        {job && !job.error && (
          <Notice tone="warn">
            {steps[job.step]}
            {(job.step === "downloading" || job.step === "installing") && `, ${job.percent} %`}
            {job.step !== "restarting" && ". Traffic goes on meanwhile."}
            {job.step === "restarting" && ". This page works again in a few minutes."}
          </Notice>
        )}
        {job?.error && (
          <Notice tone="bad">
            The update was not installed, and nothing changed. {job.error}
          </Notice>
        )}
        {running?.state === "trial" && <Notice tone="warn">Version {running.version} is on trial. It stays once everything that worked before works again.</Notice>}
        {s?.last?.undone && (
          <Notice tone="bad">
            {s.last.baseOs ? "The newer parts of Debian" : s.last.module ? `The update of ${s.parts.find((p) => p.name === s.last?.module)?.title ?? s.last.module}` : `Version ${s.last.version}`} did not work on {when(s.last.time)}, so{" "}
            {s.last.baseOs ? "those from before are" : s.last.module ? "the version from before is" : `version ${s.last.from} is`} back. {s.last.reason}
          </Notice>
        )}
        {container.isSuccess && <Notice tone="good">The newer image is in the draft. The container starts from it when you commit. An earlier configuration brings the earlier image back.</Notice>}
        {s?.supported && s.parts.length > 0 && s.parts.every((p) => p.checked && !p.error && !p.newer && !p.ready) && !uploaded && <Notice tone="good">Everything is up to date{held && " in your channel"}.</Notice>}
        {s?.last?.module && !s.last.undone && !busy && (
          <Notice tone="good">
            {s.parts.find((p) => p.name === s.last?.module)?.title ?? s.last.module} was updated on {when(s.last.time)}, without a restart.
          </Notice>
        )}
        {s?.last && !s.last.undone && s.last.live && !s.last.module && !busy && <Notice tone="good">Version {s.last.version} replaced version {s.last.from} on {when(s.last.time)}, without a restart.</Notice>}
        {s?.supported && (
          <Parts
            parts={s.parts}
            busy={!!busy || container.isPending}
            may={(p) => (p.kind === "container" ? operate : manage)}
            onInstall={(p) => {
              if (p.kind === "container") container.mutate(p.name);
              else install.mutate({ source: p.kind === "module" || p.kind === "base-os" ? p.kind : "online", name: p.kind === "module" ? p.name : undefined });
            }}
          />
        )}
        {held && (
          <Offer file={held} from="Found online, but your channel leaves it out" busy={!!busy}>
            <Button disabled={!manage} onClick={() => install.mutate({ source: "held" })}>
              Install it anyway
            </Button>
          </Offer>
        )}
        {uploaded && (
          <Offer file={uploaded} from="Uploaded" busy={!!busy}>
            <Button look={online ? "plain" : "main"} disabled={!manage} onClick={() => install.mutate({ source: "uploaded" })}>
              Install
            </Button>
          </Offer>
        )}
        {(s?.nextCheck || s?.nextInstall) && (
          <p className="text-sm text-soft">
            {[s.nextCheck && `Looks for updates ${when(s.nextCheck)}.`, s.nextInstall && `Installs them by itself ${when(s.nextInstall)}.`].filter(Boolean).join(" ")}
          </p>
        )}
        {s?.waiting && (
          <Panel title="Waiting for a restart">
            <div className="space-y-4 p-4">
              <p className="text-sm text-soft">
                Newer parts of Debian{s.waiting.packages.some((p) => p.startsWith("linux-image")) && ", with a new kernel,"} have been there since {when(s.waiting.since)}. They need a restart of one or two minutes, at a time you choose. Install them first, which does not interrupt anything.
              </p>
              <p className="font-mono text-xs break-words">{s.waiting.packages.join(", ")}</p>
              {!busy && !s.systems.some((x) => x.state === "ready") && (
                <Button disabled={!manage} onClick={() => rest.mutate()}>
                  Install them
                </Button>
              )}
            </div>
          </Panel>
        )}
        {s?.supported && (
          <Panel title="Versions on this firewall">
            <p className="px-4 py-4 text-sm text-soft">
              The firewall has two partitions and runs from one of them{running && `, now ${running.name.toUpperCase()}`}. An update that needs no restart changes that one. The other{running && `, now ${other(running.name).toUpperCase()},`} is the backup with an earlier version. It gets the updates that need a restart, and otherwise a copy of the running version after five updates or a week.
            </p>
            <Table head={["Partition", "Version", "State", "Installed", ""]} empty="Loading…">
              {["a", "b"].map((name) => ({ name, x: s.systems.find((x) => x.name === name) })).map(({ name, x }) => !x ? (
                <tr key={name}>
                  <Cell>{name.toUpperCase()}</Cell>
                  <Cell>—</Cell>
                  <Cell>
                    <Tag>empty until the next update</Tag>
                  </Cell>
                  <Cell>—</Cell>
                  <Cell />
                </tr>
              ) : (
                <tr key={name}>
                  <Cell>{name.toUpperCase()}</Cell>
                  <Cell className="font-mono text-xs">{x.version}</Cell>
                  <Cell>
                    <Tag tone={states[x.state].tone}>{states[x.state].label}</Tag>
                    {x.reason && x.state === "ready" && <p className="mt-1 text-xs text-soft">Needs a restart: {x.reason}</p>}
                  </Cell>
                  <Cell>{when(x.installed)}</Cell>
                  <Cell className="text-right">
                    {x !== running && (
                      <Button look={x.state === "ready" && !online && !uploaded ? "main" : "plain"} disabled={!manage || !!busy || running?.state === "trial"} onClick={() => setChosen(x)}>
                        {x.state === "failed" ? `Try ${name.toUpperCase()} again` : `Switch to ${name.toUpperCase()}`}
                      </Button>
                    )}
                  </Cell>
                </tr>
              ))}
            </Table>
          </Panel>
        )}
        {settings}
      </div>
      {reading && <ChangelogDialog onClose={() => setReading(false)} />}
      {chosen && (
        <Dialog title={`Switch to partition ${chosen.name.toUpperCase()} with version ${chosen.version}?`} onClose={() => setChosen(null)}>
          <div className="space-y-4 text-sm">
            <p>Nobody has a connection while the firewall restarts. That usually takes one or two minutes.</p>
            <p>If something that works now does not work afterwards, the firewall restarts once more and version {running?.version} on partition {running?.name.toUpperCase()} is back, with its configuration.</p>
            {chosen.state !== "ready" && <p>If version {chosen.version} cannot read the configuration of today, it uses the one it had last.</p>}
            <div className="flex justify-end gap-2">
              <Button onClick={() => setChosen(null)}>Cancel</Button>
              <Button
                look="main"
                onClick={() => {
                  start.mutate(chosen.name);
                  setChosen(null);
                }}
              >
                Restart
              </Button>
            </div>
          </div>
        </Dialog>
      )}
    </>
  );
}
