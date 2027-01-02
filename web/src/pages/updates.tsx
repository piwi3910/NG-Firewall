import { useQuery } from "@tanstack/react-query";
import { Megaphone, RefreshCw, Upload } from "lucide-react";
import { type ReactNode, useRef, useState } from "react";
import { send, client, take, useAction, useDraft, useRights } from "../api";
import type { components } from "../schema";
import { ChangelogDialog } from "../changelog";
import { choices, type Item } from "../form";
import { timeRanges } from "../policy";
import { scope } from "../scope";
import { bytes, Button, Cell, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { Section } from "./system";
import { texts } from "../texts/updates";

type System = components["schemas"]["InstalledSystem"];
type File = components["schemas"]["UpdateFile"];
type Part = components["schemas"]["UpdatePart"];
type Source = "uploaded" | "online" | "held" | "base-os" | "module";

const states: Record<System["state"], { label: string; tone: "good" | "warn" | "bad" | "plain" }> = {
  running: { label: "running", tone: "good" },
  trial: { label: "pending confirmation", tone: "warn" },
  ready: { label: "installed, inactive", tone: "plain" },
  previous: { label: "previous", tone: "plain" },
  failed: { label: "failed", tone: "bad" },
};

const channels = [
  { value: "major", label: "Major releases only" },
  { value: "security", label: "Security updates only" },
  { value: "nightly", label: "Nightly builds" },
];

const automatic = [
  { value: "install", label: "Install automatically, restart manually" },
  { value: "restart", label: "Install and restart automatically" },
];

const some = (v: unknown) => Array.isArray(v) && v.length > 0;
const days = choices("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday");

const looks = (i: Item) => i.disabled !== true;

const steps = {
  downloading: "Downloading",
  "backing-up": "Copying the running version to the other partition, to have a way back",
  installing: "Installing",
  checking: "The new version runs. Checking that everything still works",
  restarting: "Restarting",
  synchronizing: "Synchronizing the standby partition",
};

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
    <Panel title="Installed components">
      <Table head={["Component", "Installed", "Available", ""]} empty="Loading…">
        {parts.map((p) => (
          <tr key={`${p.kind}/${p.name}`}>
            <Cell className="min-w-52">
              <span className="font-medium">{p.title}</span>
              {p.error ? <p className="mt-1 text-xs text-bad">The check failed: {p.error}</p> : p.checked && <p className="mt-1 text-xs text-soft">Last checked {when(p.checked)}</p>}
            </Cell>
            <Cell className="font-mono text-xs break-all">{short(p, p.version)}</Cell>
            <Cell className="min-w-56">
              {p.newer ? (
                <div className="space-y-1.5">
                  <p className="font-mono text-xs break-all">
                    {p.kind === "container" && short(p, p.newer) === short(p, p.version) ? "Rebuilt image" : short(p, p.newer)}
                    {p.size ? `, ${bytes(p.size)}` : ""}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {p.security && <Tag tone="warn">Security fixes</Tag>}
                    <Tag>{p.restart ? "reboot required" : { firewall: "usually no reboot", "base-os": "reboot required", module: "no reboot", catalog: "no reboot", container: "restarts this container" }[p.kind]}</Tag>
                  </div>
                  {p.notes && <p className="text-xs whitespace-pre-line text-soft">{p.notes}</p>}
                  {p.packages && (
                    <details className="text-xs text-soft">
                      <summary className="cursor-pointer">Show packages</summary>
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
  const synchronize = useAction(() => take(client.POST("/updates/synchronize")));
  const [asking, setAsking] = useState(false);
  const [reading, setReading] = useState(false);
  const [percent, setPercent] = useState(0);
  const upload = useAction((f: Blob) => send("/updates/file", f, setPercent));
  const [chosen, setChosen] = useState<System | null>(null);
  const input = useRef<HTMLInputElement>(null);

  const settings = draft.data && (
    <Section
      look="plain"
      part={{
        key: "updates",
        title: "Release channel and schedule",
        fields: [
          { key: "channel", label: "Channel", type: "choice", none: "All releases", options: () => channels, help: texts.channel },
          { key: "checkTime", label: "Check at", placeholder: "02:00", show: (i) => looks(i) && !some(i.checkDuring), help: texts.checkTime },
          { key: "checkDays", label: "Check on", help: texts.checkDays, type: "list", only: true, any: "Every day", options: days, show: (i) => looks(i) && Boolean(i.checkTime) && !some(i.checkDuring) },
          { key: "checkDuring", label: "Or check schedule", help: texts.checkDuring, type: "list", only: true, options: timeRanges, any: "None", show: (i) => looks(i) && !i.checkTime },
          { key: "automatic", label: "Update policy", type: "choice", none: "Notify only", options: () => automatic, show: looks, help: texts.automatic },
          { key: "installTime", label: "Install at", placeholder: "03:30", show: (i) => looks(i) && Boolean(i.automatic) && !some(i.installDuring), help: texts.installTime },
          { key: "installDays", label: "Install on", help: texts.installDays, type: "list", only: true, any: "Every day", options: days, show: (i) => looks(i) && Boolean(i.automatic) && Boolean(i.installTime) && !some(i.installDuring) },
          { key: "installDuring", label: "Or maintenance window", type: "list", only: true, options: timeRanges, any: "None", show: (i) => looks(i) && Boolean(i.automatic) && !i.installTime, help: texts.installDuring },
          { key: "url", label: "Release server URL", placeholder: "Releases of Kuvryn Guard", help: texts.url },
          { key: "disabled", label: "Disable update checks", help: texts.disabled, type: "check" },
        ],
      }}
      config={draft.data.config}
    />
  );
  if (scope.kind === "shared") {
    return (
      <>
        <PageHead title="Updates" />
        {settings}
      </>
    );
  }
  const s = live.data;
  const job = s?.job;
  const busy = (job && !job.error) || upload.isPending || install.isPending || rest.isPending || start.isPending || synchronize.isPending;
  const running = s?.systems.find((x) => x.state === "running" || x.state === "trial");
  const failed = check.error ?? container.error ?? install.error ?? rest.error ?? start.error ?? synchronize.error ?? upload.error;
  const other = running?.name === "a" ? "b" : "a";
  const standby = s?.systems.find((x) => x.name === other);
  const canSynchronize = running && standby?.state !== "ready";
  const online = s?.online?.newer ? s.online : undefined;
  const held = s?.held?.newer ? s.held : undefined;
  const uploaded = s?.uploaded?.newer && s.uploaded.version !== online?.version ? s.uploaded : undefined;
  const synchronizeButton = canSynchronize && (
    <Button disabled={!manage || !!busy || running.state === "trial"} onClick={() => setAsking(true)}>
      Synchronize
    </Button>
  );
  return (
    <>
      <PageHead title="Updates" about={texts.updates}>
        <Button onClick={() => setReading(true)}>
          <Megaphone size={16} /> Release notes
        </Button>
        <Button disabled={!s?.supported || !operate || check.isPending || s.checking} onClick={() => check.mutate()}>
          <RefreshCw size={16} /> {check.isPending || s?.checking ? "Checking…" : "Check for updates"}
        </Button>
        {/* A central server only passes on small requests. */}
        {scope.kind === "own" && (
          <Button disabled={!s?.supported || !manage || !!busy} onClick={() => input.current?.click()}>
            <Upload size={16} /> Upload update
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
            {(job.step === "downloading" || job.step === "installing" || job.step === "synchronizing" || (job.step === "backing-up" && job.percent > 0)) && `, ${job.percent} %`}
            {job.step !== "restarting" && ". Traffic goes on meanwhile."}
            {job.step === "restarting" && ". This page works again in a few minutes."}
          </Notice>
        )}
        {job?.error && (
          <Notice tone="bad">
            {job.step === "synchronizing" ? "The standby partition was not synchronized. An incomplete copy is never started." : "The update was not installed, and nothing changed."} {job.error}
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
          <Offer file={held} from="Available outside your release channel" busy={!!busy}>
            <Button disabled={!manage} onClick={() => install.mutate({ source: "held" })}>
              Install anyway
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
          <Panel title="Pending reboot">
            <div className="space-y-4 p-4">
              <p className="text-sm text-soft">
                Debian package updates{s.waiting.packages.some((p) => p.startsWith("linux-image")) && ", with a new kernel,"} available since {when(s.waiting.since)}. They need a restart of one or two minutes, at a time you choose. Install them first, which does not interrupt anything.
              </p>
              <p className="font-mono text-xs break-words">{s.waiting.packages.join(", ")}</p>
              {!busy && !s.systems.some((x) => x.state === "ready") && (
                <Button disabled={!manage} onClick={() => rest.mutate()}>
                  Install
                </Button>
              )}
            </div>
          </Panel>
        )}
        {s?.supported && (
          <Panel title="Boot partitions" about={texts.partitions}>
            <Table head={["Partition", "Version", "State", "Installed", ""]} empty="Loading…">
              {["a", "b"].map((name) => ({ name, x: s.systems.find((x) => x.name === name) })).map(({ name, x }) => !x ? (
                <tr key={name}>
                  <Cell>{name.toUpperCase()}</Cell>
                  <Cell>—</Cell>
                  <Cell>
                    <Tag>empty</Tag>
                  </Cell>
                  <Cell>—</Cell>
                  <Cell className="text-right">{name === other && synchronizeButton}</Cell>
                </tr>
              ) : (
                <tr key={name}>
                  <Cell>{name.toUpperCase()}</Cell>
                  <Cell className="font-mono text-xs">{x.version}</Cell>
                  <Cell>
                    <Tag tone={states[x.state].tone}>{x.state === "previous" && x.version === running?.version ? "standby" : states[x.state].label}</Tag>
                    {x.reason && x.state === "ready" && <p className="mt-1 text-xs text-soft">Needs a restart: {x.reason}</p>}
                  </Cell>
                  <Cell>{when(x.installed)}</Cell>
                  <Cell className="text-right">
                    {x !== running && (
                      <div className="flex flex-wrap justify-end gap-2">
                        {synchronizeButton}
                        <Button look={x.state === "ready" && !online && !uploaded ? "main" : "plain"} disabled={!manage || !!busy || running?.state === "trial"} onClick={() => setChosen(x)}>
                          {x.state === "failed" ? `Try ${name.toUpperCase()} again` : `Switch to ${name.toUpperCase()}`}
                        </Button>
                      </div>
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
      {asking && running && (
        <Dialog title={`Synchronize partition ${other.toUpperCase()} with ${running.name.toUpperCase()}?`} onClose={() => setAsking(false)}>
          <div className="space-y-4 text-sm">
            <p>
              Partition {other.toUpperCase()} becomes a copy of version {running.version}, which runs on {running.name.toUpperCase()}. Traffic is not interrupted.
            </p>
            {standby && standby.version !== running.version && <p>This deletes version {standby.version} on partition {other.toUpperCase()}. You can no longer switch back to it.</p>}
            <p>Until the copy is complete, the firewall has no second version to start from.</p>
            <div className="flex justify-end gap-2">
              <Button onClick={() => setAsking(false)}>Cancel</Button>
              <Button
                look="danger"
                onClick={() => {
                  synchronize.mutate();
                  setAsking(false);
                }}
              >
                Synchronize
              </Button>
            </div>
          </div>
        </Dialog>
      )}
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
