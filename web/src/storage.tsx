import { client, type Config, take, useAction, useDraft } from "./api";
import type { Field, Item } from "./form";
import { making } from "./making";
import type { components } from "./schema";
import { live as onFirewall } from "./scope";
import { texts } from "./texts/storage";
import { Button, Notice } from "./ui";

export type StorageProfile = components["schemas"]["StorageProfile"];

export const kinds: Record<StorageProfile["type"], string> = { nfs: "NFS", smb: "SMB", iscsi: "iSCSI", "nvme-tcp": "NVMe/TCP", truenas: "TrueNAS" };

/** Such as TrueNAS, NFS. */
export const kindOf = (p: StorageProfile) => (p.type === "truenas" ? `${kinds.truenas}, ${kinds[p.protocol ?? "nfs"]}` : kinds[p.type]);

/** Whether its disks are on a file system of the storage system, where databases break and users cannot be shifted. */
const sharesFiles = (p: StorageProfile) => ["nfs", "smb"].includes(p.type === "truenas" ? (p.protocol ?? "nfs") : p.type);

/** The storage profiles, for the menu of a disk. */
export const storageProfiles = making((c: Config) => (c.storageProfiles ?? []).map((p) => ({ value: p.name, note: kindOf(p) + (p.disabled ? ", off" : "") })), "storageProfiles");

/** The profiles that have disks of a container or virtual machine, with its companions. */
export function profilesOf(c: Config, name: string) {
  const containers = (c.containers ?? []).filter((x) => x.name === name).flatMap((x) => [x, ...(x.companions ?? [])]);
  const disks = [...containers, ...(c.virtualMachines ?? []).filter((x) => x.name === name)].flatMap((x): { profile?: string }[] => x.disks ?? []);
  return [...new Set(disks.flatMap((d) => d.profile ?? []))];
}

export const profileField: Field = { key: "profile", label: "Storage profile", type: "choice", none: "Local (this firewall)", options: storageProfiles, help: texts.profile };

/** What choosing one of these profiles means for a container. */
export function StorageWarning({ profiles, databases = false }: { profiles: string[]; /** One of the directories can have a database. */ databases?: boolean }) {
  const draft = useDraft();
  const shared = (draft.data?.config.storageProfiles ?? []).filter((p) => profiles.includes(p.name) && sharesFiles(p));
  if (!shared.length) return null;
  return (
    <div className="mt-2 space-y-2">
      <Notice tone="warn">
        With a disk on NFS or SMB, this container runs without a user namespace of its own, so it is less isolated from the firewall. Use iSCSI or NVMe/TCP for what is reachable from the internet.
      </Notice>
      {databases && <Notice tone="warn">Databases such as SQLite get corrupted on NFS and SMB. Keep that directory local, or on iSCSI or NVMe/TCP.</Notice>}
    </div>
  );
}

/** Disks of a container on storage profiles. */
export const disksField: Field = {
  key: "disks",
  label: "Disks on storage profiles",
  type: "items",
  help: texts.disks,
  fresh: { path: "", profile: "" },
  fields: [
    { key: "path", label: "Mount path", placeholder: "/downloads", help: texts.path },
    { ...profileField, none: undefined },
    { key: "folder", label: "Existing folder (NFS, SMB)", placeholder: "A new one", help: texts.folder },
    { key: "sizeGb", label: "Size (GB, TrueNAS)", type: "number", placeholder: "20", help: texts.sizeGb },
    { key: "readOnly", label: "Read-only", type: "check", help: texts.readOnly },
  ],
  below: (item) => <StorageWarning profiles={((item.disks as Item[] | undefined) ?? []).map((d) => String(d.profile ?? ""))} />,
};

/** Tries a profile as the form has it now. */
export function TestProfile({ item }: { item: Item }) {
  const test = useAction(() => take(client.POST("/storage-profiles/test", { body: item as StorageProfile })));
  if (!onFirewall) return null;
  return (
    <div className="space-y-2">
      <Button type="button" disabled={test.isPending || !item.name} onClick={() => test.mutate()}>{test.isPending ? "Testing…" : "Test connection"}</Button>
      {test.error && <Notice tone="bad">{test.error.message}</Notice>}
      {test.data && <Notice tone={test.data.ok ? "good" : "bad"}>{test.data.message}</Notice>}
    </div>
  );
}
