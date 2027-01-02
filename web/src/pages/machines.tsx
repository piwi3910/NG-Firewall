import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { client, take, useAction, useRights } from "../api";
import { CollectionPage } from "../collection";
import { State } from "../feature";
import type { Field } from "../form";
import { making } from "../making";
import { ofInterface } from "../networks";
import { fixedObjects, holdsMachines, ports } from "../objects";
import { MachineScreen } from "../screen";
import { live as onFirewall, scope } from "../scope";
import { bytes, Button, Dialog, Notice } from "../ui";
import { addressAsIp, addressColumn, descriptionField, disabledField, nameColumn, nameField, text } from "./collections";

const sizeField: Field = { key: "sizeGb", label: "Size (GB)", type: "number" };
const sum: Omit<Field, "key"> = { label: "SHA-256 of the file", more: true, placeholder: "64 digits and letters", help: "From the page that offers the file. Another file is then refused" };

export function VirtualMachines() {
  const { operate } = useRights();
  // Named here, because the page only follows what it reads from the query itself.
  const { data, error, refetch } = useQuery({ queryKey: ["virtual-machines"], queryFn: () => take(client.GET("/status/virtual-machines")), refetchInterval: 5000, enabled: onFirewall });
  const [screen, setScreen] = useState("");
  const [asked, setAsked] = useState("");
  const restart = useAction(({ name, force }: { name: string; force: boolean }) => take(client.POST("/virtual-machines/{name}/restart", { params: { path: { name }, query: { force } } })));
  const find = (name: unknown) => data?.find((x) => x.name === name);
  const again = (force: boolean) =>
    restart.mutate({ name: asked, force }, {
      onSuccess: () => {
        setAsked("");
        void refetch();
      },
    });
  return (
    <CollectionPage
      name="virtualMachines"
      noun="virtual machine"
      title="Virtual machines"
      about="Each is a device in the network you choose, with the policies of that zone."
      empty="No virtual machines yet. The first one also downloads KubeVirt, which runs them."
      fresh={() => ({ name: "", interface: "", address: "auto", cpus: 2, memoryMb: 2048, diskGb: 20 })}
      columns={[
        nameColumn,
        {
          head: "State", live: true,
          cell: (i) => {
            const s = find(i.name);
            return s ? <State state={s.state} message={s.message} /> : <span className="text-soft">not committed</span>;
          },
        },
        addressColumn,
        { head: "Network", cell: text("interface") },
        {
          head: "Size",
          cell: (i) => (
            <span className="whitespace-nowrap tabular-nums">
              {String(i.cpus ?? 2)} CPU, {Number(i.memoryMb ?? 2048) / 1024} GB
            </span>
          ),
        },
        { head: "Disk used", live: true, cell: (i) => <span className="whitespace-nowrap tabular-nums">{find(i.name)?.diskBytes === undefined ? "—" : bytes(find(i.name)!.diskBytes!)}</span> },
        { head: "Processor", live: true, cell: (i) => <span className="tabular-nums">{find(i.name)?.cpuPercent === undefined ? "—" : `${find(i.name)!.cpuPercent!.toFixed(1)} %`}</span> },
        {
          head: "", live: true,
          cell: (i) => {
            const s = find(i.name);
            return operate && s && s.state !== "off" ? (
              <div className="flex gap-2">
                {/* A screen needs a session on that firewall itself. */}
                {scope.kind === "own" && <Button disabled={!s.screen} onClick={() => setScreen(s.name)}>Console</Button>}
                <Button onClick={() => setAsked(s.name)}>Restart</Button>
              </div>
            ) : null;
          },
        },
      ]}
      fields={[
        { ...nameField, help: "Small letters, digits and dashes" },
        descriptionField,
        {
          key: "interface",
          label: "Network",
          type: "choice",
          options: making((c) => ports(c, c.interfaces.filter(holdsMachines)), { kind: "interfaces", with: { type: "bridge", mode: "static" } }),
          help: "The machine joins the network of this interface like any other device. A bridge without members keeps it apart from them",
        },
        { key: "address", label: "Address", net: { from: ofInterface, free: true, only: "ipv4" }, options: fixedObjects, placeholder: "192.168.50.10", help: "The whole address belongs to the machine. auto takes a free one. Where a router gives out the addresses, choose one that it gives to nobody else" },
        { key: "cpus", label: "vCPUs", type: "number" },
        { key: "memoryMb", label: "Memory (MB)", type: "number", help: "Taken from the firewall while it runs, and about 250 MB more" },
        { key: "diskGb", label: "Disk (GB)", type: "number", help: "It can become larger later, but not smaller" },
        { key: "image", label: "Disk image", placeholder: "https://…/debian-13-generic-amd64.qcow2", help: "A ready system, as qcow2 or raw. Only used when the disk is made" },
        { key: "installer", label: "Installer ISO", placeholder: "https://…/installer.iso", help: "An ISO file, instead of a disk image. Empty it after the installation" },
        { key: "login", label: "Initial user (cloud-init)", placeholder: "admin", help: "Made at the first start of an image with cloud-init. May use sudo" },
        { key: "password", label: "Initial password", type: "password" },
        { key: "sshKeys", label: "SSH authorized keys", type: "paragraphs", more: true, placeholder: "ssh-ed25519 AAAA… me", help: "Public keys, one on each line" },
        { key: "setup", label: "Cloud-init user data", type: "file", more: true, help: "A script that starts with #!, or settings that start with #cloud-config" },
        {
          key: "disks", label: "Additional disks", type: "items", more: true, fresh: { name: "", sizeGb: 20 }, entry: "disk",
          fields: [{ key: "name", label: "Name", placeholder: "data" }, sizeField],
        },
        {
          key: "firmware", label: "Firmware", type: "choice", more: true, none: "BIOS, or UEFI on arm64",
          options: () => [{ value: "bios", label: "BIOS" }, { value: "uefi", label: "UEFI" }, { value: "secure-boot", label: "UEFI with Secure Boot" }],
          help: "Windows 11 needs Secure Boot",
        },
        {
          key: "devices", label: "Device model", type: "choice", more: true, none: "VirtIO (paravirtualized)",
          options: () => [{ value: "fast", label: "VirtIO (paravirtualized)" }, { value: "common", label: "SATA and e1000e (emulated)" }],
        },
        { key: "imageSha256", ...sum, label: "Disk image checksum (SHA-256)" },
        { key: "installerSha256", ...sum, label: "Installer checksum (SHA-256)" },
        { key: "tpm", label: "TPM 2.0", type: "check", more: true, help: "It forgets its keys when the machine restarts, so do not encrypt a disk with it" },
        { ...disabledField, label: "Powered off" },
      ]}
      convert={addressAsIp}
      note={() => <p className="text-sm text-soft">Changes restart the machine when you commit them. Only the description does not. You can change the network and the address at any time: the disks stay, and policies for the machine follow.</p>}
    >
      {error && <Notice tone="bad">{error.message}</Notice>}
      {screen && <MachineScreen name={screen} onClose={() => setScreen("")} />}
      {asked && (
        <Dialog title={`Restart ${asked}?`} onClose={() => setAsked("")}>
          <div className="space-y-4">
            <p>The system in it is asked to shut down, and then starts again. If it does not answer, power it off. That can lose what it did not write yet.</p>
            {restart.error && <Notice tone="bad">{restart.error.message}</Notice>}
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={() => setAsked("")}>Cancel</Button>
              <Button look="danger" disabled={restart.isPending} onClick={() => again(true)}>Power off and restart</Button>
              <Button look="main" disabled={restart.isPending} onClick={() => again(false)}>Restart</Button>
            </div>
          </div>
        </Dialog>
      )}
    </CollectionPage>
  );
}
