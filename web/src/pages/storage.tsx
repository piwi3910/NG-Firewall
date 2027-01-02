import { useQuery } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { useContext, useState } from "react";
import { client, take, useAction, useRights } from "../api";
import { CollectionPage } from "../collection";
import { State } from "../feature";
import type { Field, Item } from "../form";
import { Making } from "../making";
import type { components } from "../schema";
import { live as onFirewall } from "../scope";
import { kindOf, kinds, type StorageProfile, TestProfile } from "../storage";
import { Button, bytes, Cell, CopyButton, Dialog, IconButton, Notice, Panel, Table, Tag } from "../ui";
import { descriptionField, disabledField, nameColumn, nameField } from "./collections";
import { texts } from "../texts/storage";

type Disk = components["schemas"]["StorageDisk"] & { profile: string };

const of = (...types: StorageProfile["type"][]) => (i: Item) => types.includes(i.type as StorageProfile["type"]);
const trueNasSmb = (i: Item) => i.type === "truenas" && i.protocol === "smb";

const where = (i: Item) =>
  i.type === "smb" ? `//${String(i.server ?? "")}/${String(i.share ?? "")}`
  : i.type === "nfs" ? `${String(i.server ?? "")}:${String(i.share ?? "")}`
  : i.type === "truenas" ? `${String(i.server ?? "")}, ${[i.pool, i.dataset].filter(Boolean).join("/")}`
  : `${String(i.server ?? "")}, ${String(i.target ?? "")}`;

const fields: Field[] = [
  { ...nameField, help: texts.name },
  descriptionField,
  {
    key: "type", label: "Type", type: "choice", help: texts.type,
    options: () => (Object.keys(kinds) as StorageProfile["type"][]).map((value) => ({ value, label: value === "truenas" ? "TrueNAS (creates the volumes itself)" : kinds[value] })),
  },
  { key: "server", label: "Server", placeholder: "nas.example.com", help: texts.server },
  { key: "share", label: "Export path", placeholder: "/volume1/apps", help: texts.exportPath, show: of("nfs") },
  { key: "share", label: "Share", placeholder: "apps", help: texts.share, show: of("smb") },
  { key: "target", label: "Target IQN", placeholder: "iqn.2005-10.org.freenas.ctl:apps", help: texts.target, show: of("iscsi") },
  { key: "target", label: "Subsystem NQN", placeholder: "nqn.2011-06.com.truenas:apps", help: texts.subsystem, show: of("nvme-tcp") },
  { key: "pool", label: "Pool", placeholder: "tank", help: texts.pool, show: of("truenas") },
  { key: "dataset", label: "Parent dataset", placeholder: "kuvryn-guard", help: texts.dataset, show: of("truenas") },
  { key: "protocol", label: "Protocol", type: "choice", none: "NFS", options: () => (["iscsi", "nvme-tcp", "smb"] as const).map((value) => ({ value, label: kinds[value] })), help: texts.protocol, show: of("truenas") },
  { key: "username", label: "User", help: texts.username, show: of("smb", "truenas") },
  { key: "username", label: "CHAP user", placeholder: "No CHAP", help: texts.username, show: of("iscsi") },
  { key: "password", label: "Password", type: "password", help: texts.password, show: of("smb") },
  { key: "password", label: "CHAP secret", type: "password", help: texts.password, show: of("iscsi") },
  { key: "apiKey", label: "API key", type: "password", help: texts.apiKey, show: of("truenas") },
  { key: "smbUsername", label: "SMB user", help: texts.smbUsername, show: trueNasSmb },
  { key: "smbPassword", label: "SMB password", type: "password", help: texts.smbPassword, show: trueNasSmb },
  { key: "encryption", label: "SMB encryption", type: "choice", none: "Required", options: () => [{ value: "off", label: "Off" }], help: texts.encryption, show: of("smb") },
  { key: "serverTls", label: "API certificate", type: "choice", none: "Validate", options: () => [{ value: "no-verify", label: "Do not validate" }], help: texts.serverTls, show: of("truenas") },
  { key: "certificate", label: "CA certificate (PEM)", type: "file", more: true, help: texts.certificate, show: of("truenas") },
  { key: "folder", label: "Folder", placeholder: "kuvryn-guard", more: true, help: texts.root, show: of("nfs", "smb") },
  { key: "nfsVersion", label: "NFS version", type: "choice", none: "4", options: () => [{ value: "3" }], more: true, help: texts.nfsVersion, show: of("nfs") },
  { key: "lun", label: "LUN", type: "number", placeholder: "0", more: true, help: texts.lun, show: of("iscsi") },
  { key: "lun", label: "Namespace ID", type: "number", placeholder: "1", more: true, help: texts.lun, show: of("nvme-tcp") },
  { ...disabledField, help: texts.disabled },
];

export function Storage() {
  const { manage } = useRights();
  const making = useContext(Making);
  const { data, error, refetch } = useQuery({ queryKey: ["storage"], queryFn: () => take(client.GET("/status/storage")), refetchInterval: 5000, enabled: onFirewall });
  const remove = useAction((d: Disk) => take(client.DELETE("/status/storage/{profile}/disks/{id}", { params: { path: { profile: d.profile, id: d.id } } })));
  const [asked, setAsked] = useState<Disk | null>(null);
  const find = (name: unknown) => data?.find((x) => x.name === name);
  const disks = (data ?? []).flatMap((p) => p.disks.map((d): Disk => ({ ...d, profile: p.name })));
  return (
    <CollectionPage
      name="storageProfiles"
      noun="storage profile"
      title="Storage profiles"
      about={texts.storageProfiles}
      empty="No storage profiles yet. Disks are on this firewall."
      fresh={() => ({ name: "", type: "nfs" })}
      columns={[
        nameColumn,
        { head: "Type", cell: (i) => <span className="whitespace-nowrap">{kindOf(i as StorageProfile)}</span> },
        { head: "Location", cell: (i) => <span className="break-all">{where(i)}</span> },
        {
          head: "State", live: true,
          cell: (i) => {
            const s = find(i.name);
            return s ? <State state={s.state} message={s.message} /> : <span className="text-soft">not committed</span>;
          },
        },
        {
          head: "Free", live: true,
          cell: (i) => {
            const s = find(i.name);
            return <span className="whitespace-nowrap tabular-nums">{s?.sizeBytes ? `${bytes(s.freeBytes ?? 0)} of ${bytes(s.sizeBytes)}` : "—"}</span>;
          },
        },
        { head: "Disks", live: true, cell: (i) => <span className="tabular-nums">{find(i.name)?.disks.length ?? "—"}</span> },
      ]}
      fields={fields}
      tools={(i) => <TestProfile item={i} />}
      note={(i) => {
        const name = find(i.name)?.initiator;
        return name ? (
          <p className="flex flex-wrap items-center gap-2 text-sm">
            <span className="text-soft">Initiator name of this firewall</span> <code className="font-mono text-xs break-all">{name}</code> <CopyButton text={name} />
          </p>
        ) : null;
      }}
    >
      {error && <Notice tone="bad">{error.message}</Notice>}
      {!making && onFirewall && disks.length > 0 && (
        <Panel title="Disks" about={texts.disksOn} className="mt-4">
          <Table head={["Used by", "Disk", "Storage profile", "Path on the storage system", "State", ""]} empty="" sorts>
            {disks.map((d) => (
              <tr key={`${d.profile}/${d.id}`}>
                <Cell>{d.workload} <span className="text-xs text-soft">{d.machine ? "virtual machine" : "container"}</span></Cell>
                <Cell className="font-mono text-xs">{d.path}</Cell>
                <Cell>{d.profile}</Cell>
                <Cell className="font-mono text-xs break-all">{d.place ?? "—"}</Cell>
                <Cell>
                  <Tag tone={!d.inUse ? "plain" : d.ready ? "good" : "warn"}>{!d.inUse ? "orphaned" : d.ready ? "connected" : "waiting"}</Tag>
                  {d.message && <p className="mt-1 max-w-md text-xs break-words text-soft">{d.message}</p>}
                </Cell>
                <Cell className="w-0 py-1">
                  {manage && !d.inUse && (
                    <IconButton
                      label={`Delete ${d.path} of ${d.workload}`}
                      onClick={() => {
                        remove.reset();
                        setAsked(d);
                      }}
                    >
                      <Trash2 size={16} />
                    </IconButton>
                  )}
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
      {asked && (
        <Dialog title={`Delete ${asked.path} of ${asked.workload}?`} onClose={() => setAsked(null)}>
          <div className="space-y-4 text-sm">
            {remove.error && <Notice tone="bad">{remove.error.message}</Notice>}
            <p>Its data on {asked.profile}{asked.place && <> at <code className="font-mono text-xs break-all">{asked.place}</code></>} is deleted at once, without a commit. This cannot be undone.</p>
            <div className="flex justify-end gap-2 border-t border-line pt-4">
              <Button onClick={() => setAsked(null)}>Cancel</Button>
              <Button look="danger" disabled={remove.isPending} onClick={() => remove.mutate(asked, { onSuccess: () => { setAsked(null); void refetch(); } })}>
                Delete permanently
              </Button>
            </div>
          </div>
        </Dialog>
      )}
    </CollectionPage>
  );
}
