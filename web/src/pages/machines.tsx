import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { client, take, useAction, useRights } from "../api";
import { CollectionPage } from "../collection";
import { Orphaned } from "../data";
import { State } from "../feature";
import type { Field } from "../form";
import { making } from "../making";
import { ofInterface } from "../networks";
import { fixedObjects, holdsMachines, ports } from "../objects";
import { MachineScreen } from "../screen";
import { live as onFirewall, scope } from "../scope";
import { bytes, Button, Dialog, Notice } from "../ui";
import { addressAsIp, addressColumn, descriptionField, disabledField, nameColumn, nameField, text } from "./collections";
import { profileField } from "../storage";
import { machineDevices } from "./hostdevices";
import { texts } from "../texts/machines";

const sizeField: Field = { key: "sizeGb", label: "Size (GB)", help: texts.sizeGb, type: "number" };
const sum: Omit<Field, "key"> = { label: "SHA-256 of the file", more: true, placeholder: "64 digits and letters", help: texts.name };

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
      about={texts.virtualMachines}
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
        { ...nameField, help: texts.name2 },
        descriptionField,
        {
          key: "interface",
          label: "Network",
          type: "choice",
          options: making((c) => ports(c, c.interfaces.filter(holdsMachines)), { kind: "interfaces", with: { type: "bridge", mode: "static" } }),
          help: texts.interface,
        },
        { key: "address", label: "Address", net: { from: ofInterface, free: true, only: "ipv4" }, options: fixedObjects, placeholder: "192.168.50.10", help: texts.address },
        { key: "cpus", label: "vCPUs", help: texts.cpus, type: "number" },
        { key: "memoryMb", label: "Memory (MB)", type: "number", help: texts.memoryMb },
        { key: "diskGb", label: "Disk (GB)", type: "number", help: texts.diskGb },
        machineDevices,
        { key: "image", label: "Disk image", placeholder: "https://…/debian-13-generic-amd64.qcow2", help: texts.image },
        { key: "installer", label: "Installer ISO", placeholder: "https://…/installer.iso", help: texts.installer },
        { key: "login", label: "Initial user (cloud-init)", placeholder: "admin", help: texts.login },
        { key: "password", label: "Initial password", help: texts.password, type: "password" },
        { key: "sshKeys", label: "SSH authorized keys", type: "paragraphs", more: true, placeholder: "ssh-ed25519 AAAA… me", help: texts.sshKeys },
        { key: "setup", label: "Cloud-init user data", type: "file", more: true, help: texts.setup },
        {
          key: "disks", label: "Additional disks", help: texts.disks, type: "items", more: true, fresh: { name: "", sizeGb: 20 }, of: "virtualMachines.disks",
          fields: [{ key: "name", label: "Name", help: texts.name3, placeholder: "data" }, sizeField, profileField],
        },
        {
          key: "firmware", label: "Firmware", type: "choice", more: true, none: "BIOS, or UEFI on arm64",
          options: () => [{ value: "bios", label: "BIOS" }, { value: "uefi", label: "UEFI" }, { value: "secure-boot", label: "UEFI with Secure Boot" }],
          help: texts.firmware,
        },
        {
          key: "devices", label: "Device model", help: texts.devices, type: "choice", more: true, none: "VirtIO (paravirtualized)",
          options: () => [{ value: "fast", label: "VirtIO (paravirtualized)" }, { value: "common", label: "SATA and e1000e (emulated)" }],
        },
        { key: "imageSha256", ...sum, label: "Disk image checksum (SHA-256)", help: texts.imageSha256 },
        { key: "installerSha256", ...sum, label: "Installer checksum (SHA-256)", help: texts.installerSha256 },
        { key: "tpm", label: "TPM 2.0", type: "check", more: true, help: texts.tpm },
        {
          key: "otherAddresses", label: "Allow other source addresses", type: "check", more: true, help: texts.otherAddresses,
          below: (i) => (i.otherAddresses ? <Notice tone="warn">This machine can take over the address of any device in its network. Only allow it for a system that you trust.</Notice> : null),
        },
        { ...disabledField, label: "Powered off" },
      ]}
      convert={addressAsIp}
    >
      {error && <Notice tone="bad">{error.message}</Notice>}
      <div className="mt-6">
        <Orphaned />
      </div>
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
