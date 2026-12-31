import { useQuery } from "@tanstack/react-query";
import { RefreshCw, Upload } from "lucide-react";
import { type ReactNode, useRef, useState } from "react";
import { ApiError, base, client, take, useAction, useDraft, useRights } from "../api";
import type { components } from "../schema";
import { choices, type Item } from "../form";
import { scope } from "../scope";
import { bytes, Button, Cell, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { Section } from "./system";

type System = components["schemas"]["InstalledSystem"];
type File = components["schemas"]["UpdateFile"];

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
      <div className="space-y-4 p-5">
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

export function Updates() {
  const { manage, operate } = useRights();
  const draft = useDraft();
  const live = useQuery({ queryKey: ["updates"], queryFn: () => take(client.GET("/status/updates")), refetchInterval: 2000, enabled: scope.kind !== "shared" });
  const check = useAction(() => take(client.POST("/updates/check")));
  const install = useAction((source: "uploaded" | "online" | "held") => take(client.POST("/updates/install", { body: { source } })));
  const rest = useAction(() => take(client.POST("/updates/install", { body: { source: "uploaded", complete: true } })));
  const start = useAction((system: string) => take(client.POST("/updates/start", { body: { system } })));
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
          { key: "channel", label: "Channel", type: "choice", none: "Every release", options: () => channels, help: "Which versions this firewall gets" },
          { key: "checkTime", label: "Look at", placeholder: "02:00", show: looks, help: "Local time of the firewall. Empty means once a day at no fixed time" },
          { key: "checkDays", label: "Look on", type: "list", only: true, any: "Every day", options: days, show: (i) => looks(i) && Boolean(i.checkTime) },
          { key: "automatic", label: "When there is a new version", type: "choice", none: "Only tell me", options: () => automatic, show: looks, help: "A version that does not work is undone by itself, and not tried again" },
          { key: "installTime", label: "Install at", placeholder: "03:30", show: (i) => looks(i) && Boolean(i.automatic), help: "Local time of the firewall. Most versions need no restart. One takes one or two minutes without any connection" },
          { key: "installDays", label: "Install on", type: "list", only: true, any: "Every day", options: days, show: (i) => looks(i) && Boolean(i.automatic) },
          { key: "url", label: "Web address of the versions", placeholder: "Releases of NG Firewall", help: "Only for a server of your own" },
          { key: "disabled", label: "Never look for new versions", type: "check" },
        ],
      }}
      config={draft.data.config}
    />
  );
  if (scope.kind === "shared") {
    return (
      <>
        <PageHead title="Updates" about="Where firewalls look for new versions of their software." />
        {settings}
      </>
    );
  }
  const s = live.data;
  const job = s?.job;
  const busy = (job && !job.error) || upload.isPending || install.isPending || rest.isPending || start.isPending;
  const running = s?.systems.find((x) => x.state === "running" || x.state === "trial");
  const failed = check.error ?? install.error ?? rest.error ?? start.error ?? upload.error;
  const online = s?.online?.newer ? s.online : undefined;
  const held = s?.held?.newer ? s.held : undefined;
  const uploaded = s?.uploaded?.newer && s.uploaded.version !== online?.version ? s.uploaded : undefined;
  return (
    <>
      <PageHead title="Updates" about="Most versions are installed without a restart, and traffic goes on. If a new version does not work, the old one returns by itself.">
        <Button disabled={!s?.supported || !operate || check.isPending} onClick={() => check.mutate()}>
          <RefreshCw size={16} /> Look for updates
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
      <div className="space-y-5">
        {live.error && !(job && !job.error) && <Notice tone="bad">{live.error.message}</Notice>}
        {failed && <Notice tone="bad">{failed.message}</Notice>}
        {s && !s.supported && <Notice tone="warn">This firewall was not installed from the NG Firewall image, so it cannot update itself. Update its Debian packages instead.</Notice>}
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
            Version {s.last.version} did not work on {when(s.last.time)}, so version {s.last.from} is back. {s.last.reason}
          </Notice>
        )}
        {s?.checkError && <Notice tone="warn">Looking for a new version did not work: {s.checkError}.</Notice>}
        {s?.supported && s.checked && !s.checkError && !online && !uploaded && <Notice tone="good">There is no newer version{held && " in your channel"}. Last looked {when(s.checked)}.</Notice>}
        {s?.last && !s.last.undone && s.last.live && !busy && <Notice tone="good">Version {s.last.version} replaced version {s.last.from} on {when(s.last.time)}, without a restart.</Notice>}
        {online && (
          <Offer file={online} from="Found online" busy={!!busy}>
            <Button look="main" disabled={!manage} onClick={() => install.mutate("online")}>
              Download and install
            </Button>
          </Offer>
        )}
        {held && (
          <Offer file={held} from="Found online, but your channel leaves it out" busy={!!busy}>
            <Button disabled={!manage} onClick={() => install.mutate("held")}>
              Install it anyway
            </Button>
          </Offer>
        )}
        {uploaded && (
          <Offer file={uploaded} from="Uploaded" busy={!!busy}>
            <Button look={online ? "plain" : "main"} disabled={!manage} onClick={() => install.mutate("uploaded")}>
              Install
            </Button>
          </Offer>
        )}
        {(s?.nextCheck || s?.nextInstall) && (
          <p className="text-sm text-soft">
            {[s.nextCheck && `Looks for a new version ${when(s.nextCheck)}.`, s.nextInstall && `Installs one by itself ${when(s.nextInstall)}.`].filter(Boolean).join(" ")}
          </p>
        )}
        {s?.waiting && (
          <Panel title="Waiting for a restart">
            <div className="space-y-4 p-5">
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
            <p className="px-5 py-4 text-sm text-soft">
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
