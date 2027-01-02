import { useQuery } from "@tanstack/react-query";
import { useContext, useState } from "react";
import { client, take, useAction, useDraft, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import { Feature } from "../feature";
import { choices, type Field, Input, type Item } from "../form";
import { LogLink } from "../logs";
import { Making, making } from "../making";
import { timeRanges } from "../policy";
import type { components } from "../schema";
import { live as onFirewall, scope } from "../scope";
import { Button, bytes, Cell, CopyButton, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { isCloud, placeFields, SignIn, where } from "./backups";
import { descriptionField, disabledField, nameColumn, nameField } from "./collections";
import { Section } from "./system";

type Stored = components["schemas"]["StoredWorkloadBackup"];

// Schedules say how many to keep, and one password encrypts everything.
const destinationFields = placeFields
  .filter((f) => !["filePassword", "encrypt", "keep"].includes(f.key))
  .map((f): Field => (f.key === "folder" && f.placeholder?.includes("firewall") ? { ...f, placeholder: f.placeholder.replace("firewall", "firewall-vms") } : f));

const destinations = making((c) => (c.workloadBackup?.destinations ?? []).map((d) => ({ value: d.name })), "workloadBackup.destinations");

const scheduleFields: Field[] = [
  nameField,
  descriptionField,
  { key: "destination", label: "Destination", type: "choice", options: destinations },
  { key: "containers", label: "Containers", type: "list", only: true, options: (c) => (c.containers ?? []).map((x) => ({ value: x.name })), help: "With their pods and data. Choose nothing here and no virtual machine to back up everything, also what you add later" },
  { key: "virtualMachines", label: "Virtual machines", type: "list", only: true, options: (c) => (c.virtualMachines ?? []).map((x) => ({ value: x.name })), help: "With all their disks" },
  { key: "time", label: "Time", placeholder: "02:30", help: "Local time of the firewall. Leave it empty to run when a time range begins" },
  { key: "days", label: "Days", type: "list", only: true, options: choices("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"), help: "Empty means every day" },
  { key: "during", label: "In time ranges", type: "list", only: true, options: timeRanges, any: "Always", help: "Such as every third Friday" },
  { key: "keep", label: "Backups to keep", type: "number", placeholder: "14", help: "Each holds everything, but only takes the space of what changed" },
  { ...disabledField, label: "Only run by hand" },
];

const password: Field = {
  key: "password",
  label: "Password that encrypts the backups",
  type: "password",
  help: "At least 10 characters. Keep it somewhere else too: without it nobody can read the backups, not even this firewall after a new installation. With another one, a new set of backups begins. Older backups show up again when you enter theirs",
};

const states = { running: "warn", complete: "good", partial: "warn", failed: "bad", deleting: "plain" } as const;
const places = { available: "good", unavailable: "bad", starting: "warn", off: "plain" } as const;
const selection = (i: Item) => [...((i.containers as string[] | undefined) ?? []), ...((i.virtualMachines as string[] | undefined) ?? [])];

function Restore({ backup, onClose, onDone }: { backup: Stored; onClose: () => void; onDone: (said: string) => void }) {
  const can = backup.workloads.filter((w) => w.stored);
  const [item, setItem] = useState<Item>({ name: can.length === 1 ? can[0]!.name : "" });
  const restore = useAction(() => take(client.POST("/workload-backups/{id}/restore", { params: { path: { id: backup.id } }, body: { name: String(item.name), as: item.as ? String(item.as) : undefined } })));
  const chosen = can.find((w) => w.name === item.name);
  const replaces = chosen?.exists && (!item.as || item.as === item.name);
  const set = (key: string) => (v: unknown) => setItem({ ...item, [key]: v });
  return (
    <Dialog title={`Restore from ${when(backup.started)}`} onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          restore.mutate(undefined, {
            onSuccess: (r) => onDone(r.commit ? `The settings of ${String(item.as || item.name)} are in the draft again. Commit it to start it. Its data comes back meanwhile.` : `${String(item.name)} is being restored.`),
          });
        }}
      >
        {restore.error && <Notice tone="bad">{restore.error.message}</Notice>}
        <Input
          field={{ key: "name", label: "What", type: "choice", options: () => can.map((w) => ({ value: w.name, label: `${w.name}, ${w.type === "container" ? "container" : "virtual machine"}${w.bytes === undefined ? "" : `, ${bytes(w.bytes)}`}` })) }}
          item={item}
          config={{} as never}
          onChange={set("name")}
        />
        <Input
          field={{ key: "as", label: "Under another name", placeholder: chosen ? `${chosen.name}-restored` : "", help: "Makes a second one next to it, with an address of its own. Good to look at old data. Leave it empty to bring back the original, which replaces its current data" }}
          item={item}
          config={{} as never}
          onChange={set("as")}
        />
        {replaces && <Notice tone="warn">{`${chosen.name} stops for a moment at the end, and the data it has now is replaced. Its settings stay as they are.`}</Notice>}
        <div className="flex justify-end gap-2">
          <Button type="button" onClick={onClose}>Cancel</Button>
          <Button type="submit" look={replaces ? "danger" : "main"} disabled={!item.name || restore.isPending}>
            {replaces ? "Replace its data" : "Restore"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function WorkloadBackup() {
  const draft = useDraft();
  const { manage } = useRights();
  const visiting = useContext(Making);
  const [signing, setSigning] = useState("");
  const [restoring, setRestoring] = useState<Stored | null>(null);
  const [deleting, setDeleting] = useState<Stored | null>(null);
  const [said, setSaid] = useState("");
  const status = useQuery({
    queryKey: ["workload-backups"],
    queryFn: () => take(client.GET("/status/workload-backups")),
    refetchInterval: (q) => (q.state.data?.running ? 2000 : 5000),
    enabled: onFirewall,
  });
  const start = useAction((schedule: string) => take(client.POST("/workload-backups", { body: { schedule } })));
  const remove = useAction((id: string) => take(client.DELETE("/workload-backups/{id}", { params: { path: { id } } })));
  const forget = useAction((name: string) => take(client.DELETE("/tools/backup-key/{name}", { params: { path: { name }, query: { workloads: true } } })));
  const s = status.data;
  const again = () => void status.refetch();

  const schedules = (
    <CollectionPage
      part
      name="workloadBackup.schedules"
      noun="schedule"
      title="Schedules"
      about="What is backed up, where to, and when. Containers and machines go on running meanwhile."
      empty="No schedules yet. Add a destination first."
      fresh={() => ({ name: "", destination: draft.data?.config.workloadBackup?.destinations?.length === 1 ? draft.data.config.workloadBackup.destinations[0]!.name : "", time: "02:30" })}
      columns={[
        nameColumn,
        { head: "What", cell: (i) => <Words of={selection(i)} any="all containers and virtual machines" /> },
        { head: "Destination", cell: (i) => String(i.destination ?? "") },
        { head: "When", cell: (i) => <><span className="whitespace-nowrap">{i.disabled ? "by hand" : i.time ? String(i.time) : "when the time range begins"}</span> {!i.disabled && <Words of={[...((i.days as string[] | undefined) ?? []), ...((i.during as string[] | undefined) ?? [])]} any="every day" />}</> },
        { head: "Keeps", cell: (i) => String(i.keep ?? 14) },
        {
          head: "Last and next", live: true,
          cell: (i) => {
            const x = s?.schedules.find((y) => y.name === i.name);
            if (!x) return <span className="text-soft">not committed</span>;
            return (
              <div className="text-sm">
                <span className="whitespace-nowrap">{x.last ? when(x.last) : "never ran"}</span>
                {x.error && <p className="max-w-xs text-xs break-words text-bad">{x.error}</p>}
                {x.next && <p className="text-xs whitespace-nowrap text-soft">next {when(x.next)}</p>}
              </div>
            );
          },
        },
        {
          head: "", live: true,
          cell: (i) => manage && s?.schedules.some((y) => y.name === i.name) ? (
            <Button className="whitespace-nowrap" disabled={start.isPending} onClick={() => start.mutate(String(i.name), { onSuccess: again })}>Back up now</Button>
          ) : null,
        },
      ]}
      fields={scheduleFields}
    />
  );
  const to = (
    <CollectionPage
      part
      minor
      name="workloadBackup.destinations"
      noun="destination"
      title="Destinations"
      about="Places outside this firewall. Give each firewall a folder of its own."
      empty="No destinations yet. Velero starts with the first one, and uses nothing until then."
      fresh={() => ({ name: "", type: "smb" })}
      columns={[
        nameColumn,
        { head: "Place", cell: (i) => <span className="break-all">{where(i)}</span> },
        {
          head: "State", live: true,
          cell: (i) => {
            const x = s?.destinations.find((y) => y.name === i.name);
            if (!x) return <span className="text-soft">not committed</span>;
            return (
              <>
                <Tag tone={places[x.state]}>{x.state}</Tag>
                {x.message && <p className={`mt-1 max-w-md text-xs break-words ${x.state === "unavailable" ? "text-bad" : "text-soft"}`}>{x.message}</p>}
              </>
            );
          },
        },
        {
          head: "", live: true,
          cell: (i) => (
            <div className="flex flex-wrap gap-2">
              {isCloud(i) && (
                <Button className="whitespace-nowrap" look={i.token ? "quiet" : "main"} disabled={!manage || scope.kind === "shared"} onClick={() => setSigning(String(i.name))}>
                  {i.token ? "Sign in again" : "Sign in"}
                </Button>
              )}
              {manage && s?.destinations.find((y) => y.name === i.name)?.hostKey && (
                <Button look="quiet" title="Only when the server was installed again" disabled={forget.isPending} onClick={() => forget.mutate(String(i.name), { onSuccess: again })}>
                  Forget the server key
                </Button>
              )}
            </div>
          ),
        },
      ]}
      fields={destinationFields}
    />
  );
  // Another dialog only wants the one for its entry.
  if (visiting) return visiting.kind === "workloadBackup.schedules" ? schedules : to;
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const w = config.workloadBackup;
  const on = !w?.disabled;
  const run = s?.running;
  const error = status.error ?? start.error ?? remove.error ?? forget.error;
  return (
    <>
      <PageHead title="VM and pod backup" about="Backs up your virtual machines, containers and pods with their data, using Velero, and brings them back. The configuration of the firewall itself has its own page, Backups." />
      <div className="mb-4 space-y-2 empty:hidden">
        {error && <Notice tone="bad">{error.message}</Notice>}
        {said && <Notice tone="good">{said}</Notice>}
      </div>
      {w?.destinations?.length ? (
        <Feature
          title="Backups with Velero"
          part="workloadBackup"
          value={on ? "on" : "off"}
          modes={[
            { value: "off", label: "Off", about: "No backups and no restores. Velero does not run. What is stored stays there." },
            { value: "on", label: "On", about: "Schedules run. Velero uses about 165 MB of memory, and more during a backup." },
          ]}
          modules={["platform", "backup"]}
          onChange={(c, v) => void (c.workloadBackup = { ...c.workloadBackup, disabled: v === "off" ? true : undefined })}
        />
      ) : (
        <div className="mb-4">
          <Notice tone="info">To begin: save a password, add a destination such as a NAS, and add a schedule. Then commit. The first backup holds everything, later ones only send what changed.</Notice>
        </div>
      )}
      {run && (
        <Panel title={run.restore ? "Restoring" : "Backing up"} className="mb-4">
          <div role="status" className="space-y-3 p-4 text-sm">
            <p><span className="font-medium">{run.name}</span>: {run.step}{s.waiting ? `. ${s.waiting} more waiting` : ""}</p>
            {run.totalBytes ? (
              <>
                <progress className="h-2 w-full accent-accent" aria-label="Progress" max={run.totalBytes} value={run.bytes ?? 0} />
                <p className="text-soft tabular-nums">{bytes(run.bytes ?? 0)} of {bytes(run.totalBytes)}, since {when(run.started)}</p>
              </>
            ) : null}
          </div>
        </Panel>
      )}
      <Section part={{ key: "workloadBackup", title: "Encryption", fields: [password] }} config={config} look={w?.password ? "plain" : "main"} />
      {to}
      {schedules}
      {onFirewall && (
        <Panel title="Stored backups" className="mt-4">
          <Table head={["Made", "Schedule", "Destination", "State", "Holds", ""]} empty="Nothing is stored yet. Backups that another installation left at a destination show up here too, when the password is the same.">
            {(s?.backups ?? []).map((b) => (
              <tr key={`${b.destination}/${b.id}`}>
                <Cell sort={b.started} className="whitespace-nowrap">{when(b.started)}</Cell>
                <Cell>{b.schedule}{b.firewall && <p className="text-xs text-soft">{b.firewall}</p>}</Cell>
                <Cell>{b.destination}</Cell>
                <Cell>
                  <Tag tone={states[b.state]}>{b.state}</Tag>
                  {b.message && <p className="mt-1 max-w-xs text-xs break-words text-bad">{b.message}</p>}
                </Cell>
                <Cell>
                  <ul className="text-sm">
                    {b.workloads.map((x) => (
                      <li key={x.name} className={x.stored ? "" : "text-bad"}>
                        {x.name} <span className="text-xs text-soft">{x.stored ? (x.bytes === undefined ? "" : bytes(x.bytes)) : (x.message ?? "missing")}</span>
                      </li>
                    ))}
                  </ul>
                </Cell>
                <Cell className="w-0">
                  {manage && (
                    <div className="flex justify-end gap-2">
                      <Button disabled={!b.workloads.some((x) => x.stored) || b.state === "running" || b.state === "deleting"} onClick={() => (setSaid(""), setRestoring(b))}>Restore</Button>
                      <Button look="quiet" disabled={b.state === "running" || b.state === "deleting"} onClick={() => setDeleting(b)}>Delete</Button>
                    </div>
                  )}
                </Cell>
              </tr>
            ))}
          </Table>
          <p className="px-4 py-4 text-sm text-soft">Failures and restores are also in the <LogLink>log</LogLink>, and can send a notification.</p>
        </Panel>
      )}
      {s?.publicKey && w?.destinations?.some((d) => d.type === "sftp" && !d.password) && (
        <Panel title="Key of this firewall" className="mt-4">
          <div className="space-y-2 p-4 text-sm">
            <p className="text-soft">For SFTP without a password. Put this line into the file .ssh/authorized_keys of the user on the server.</p>
            <p className="font-mono text-xs break-all">{s.publicKey}</p>
            <CopyButton text={s.publicKey} />
          </div>
        </Panel>
      )}
      {signing && <SignIn name={signing} workloads onClose={() => setSigning("")} />}
      {restoring && <Restore backup={restoring} onClose={() => setRestoring(null)} onDone={(text) => (setRestoring(null), setSaid(text), again())} />}
      {deleting && (
        <Dialog title={`Delete the backup from ${when(deleting.started)}?`} onClose={() => setDeleting(null)}>
          <div className="space-y-4">
            <p>It cannot be brought back. Other backups stay complete. The space at the destination is free a day or more later.</p>
            {remove.error && <Notice tone="bad">{remove.error.message}</Notice>}
            <div className="flex justify-end gap-2">
              <Button onClick={() => setDeleting(null)}>Cancel</Button>
              <Button look="danger" disabled={remove.isPending} onClick={() => remove.mutate(deleting.id, { onSuccess: () => (setDeleting(null), again()) })}>Delete</Button>
            </div>
          </div>
        </Dialog>
      )}
    </>
  );
}
