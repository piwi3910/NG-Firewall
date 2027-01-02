import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2, Upload } from "lucide-react";
import { useRef, useState } from "react";
import { client, send, take } from "./api";
import type { Field, Item } from "./form";
import { making, type Option } from "./making";
import { fixedObjects } from "./objects";
import type { components } from "./schema";
import { texts } from "./texts/collections";
import { Button, bytes, Cell, IconButton, Notice, Panel, Table, when } from "./ui";

type Known = components["schemas"]["KnownDhcpOption"];

let known: Known[] = [];

/** The DHCP options that every firewall knows. main.tsx loads them, so the menus have them. */
export const useDhcpOptions = () =>
  useQuery({
    queryKey: ["dhcp-options"],
    queryFn: async () => (known = await take(client.GET("/dhcp-options"))),
    staleTime: Infinity,
  });

const self: Option = { value: "firewall", label: "firewall  This firewall", group: "This firewall" };

/** Addresses, or the word for this firewall. */
export const orThisFirewall = making((c) => [self, ...fixedObjects(c)], ...fixedObjects.makes!);

const headings: Record<Known["category"], string> = { network: "Network", time: "Time", boot: "Boot", voice: "Voice", wireless: "Wireless", services: "Services" };

const aboutOption = (i: Item) => known.find((o) => o.name === i.code) ?? known.find((o) => o.kind !== "unifi" && String(o.code) === i.code);
const kindOf = (i: Item) => (i.type && i.type !== "auto" ? String(i.type) : (aboutOption(i)?.kind ?? ""));
const takesAddresses = (i: Item) => ["addresses", "unifi"].includes(kindOf(i)) && !(i.value && !(i.addresses as string[] | undefined)?.length);

/** Options that the settings of a network have inputs for. */
const settings = ["router", "dns-servers", "ntp-servers", "domain-name"];

const types: Option[] = [
  { value: "text", label: "Text" },
  { value: "hex", label: "Hexadecimal" },
  { value: "addresses", label: "IP addresses" },
  { value: "uint8", label: "8-bit unsigned" },
  { value: "uint16", label: "16-bit unsigned" },
  { value: "uint32", label: "32-bit unsigned" },
  { value: "int32", label: "32-bit signed" },
  { value: "boolean", label: "Boolean" },
];

/** The DHCP options of a network, or of one device in it. */
export const optionsField = (network: boolean): Field => ({
  key: "options",
  label: "DHCP options",
  type: "items",
  help: network ? texts.dhcpOptions : texts.dhcpDeviceOptions,
  fields: [
    {
      key: "code",
      label: "Option",
      help: texts.dhcpCode,
      placeholder: "Name or number",
      options: () =>
        known
          .filter((o) => !network || !settings.includes(o.name))
          .map((o) => ({ value: o.name, label: `${o.code ?? `v6-${o.codeIpv6}`}  ${o.title}`, group: headings[o.category], find: `${o.code ?? ""} ${o.name} ${o.title}` })),
      // What was entered for another option does not fit this one.
      then: (v, i) => (takesAddresses({ ...i, code: v }) ? { value: "" } : { addresses: undefined }),
    },
    { key: "type", label: "Type", help: texts.dhcpType, type: "choice", none: "Auto", options: () => types, show: (i) => Boolean(i.code) && !aboutOption(i) },
    { key: "addresses", label: "Addresses", type: "list", options: orThisFirewall, net: {}, show: takesAddresses, as: (i) => ({ label: aboutOption(i)?.title ?? "Addresses" }) },
    {
      key: "value",
      label: "Value",
      show: (i) => !takesAddresses(i),
      as: (i) => {
        const o = aboutOption(i);
        return { label: o?.title ?? "Value", placeholder: o?.example, options: () => (["host", "timezone", "posix-timezone"].includes(o?.kind ?? "") ? [self] : []) };
      },
    },
    { key: "always", label: "Always send (force)", help: texts.dhcpAlways, type: "check" },
    { key: "disabled", label: "Off", type: "check" },
  ],
});

export const bootFields: Field[] = [
  { key: "boot.server", label: "Boot server (TFTP)", options: orThisFirewall, net: { only: "ipv4" }, placeholder: "This firewall", help: texts.bootServer, more: true },
  { key: "boot.bios", label: "Boot file, BIOS", placeholder: "undionly.kpxe", help: texts.bootBios, more: true },
  { key: "boot.uefi", label: "Boot file, UEFI x86-64", placeholder: "ipxe.efi", help: texts.bootUefi, more: true },
  { key: "boot.uefiArm64", label: "Boot file, UEFI ARM64", placeholder: "ipxe-arm64.efi", help: texts.bootArm, more: true },
  { key: "boot.httpUrl", label: "HTTP boot URL, x86-64", placeholder: "http://192.168.1.10/ipxe.efi", help: texts.bootHttp, more: true },
  { key: "boot.httpUrlArm64", label: "HTTP boot URL, ARM64", placeholder: "http://192.168.1.10/ipxe-arm64.efi", help: texts.bootHttpArm, more: true },
  { key: "boot.ipxe", label: "iPXE script", placeholder: "http://192.168.1.10/menu.ipxe", help: texts.bootIpxe, more: true },
];

/** The files of the TFTP server. */
export function BootFiles() {
  const queries = useQueryClient();
  const { data } = useQuery({ queryKey: ["boot-files"], queryFn: () => take(client.GET("/boot-files")) });
  const chosen = useRef<HTMLInputElement>(null);
  const [percent, setPercent] = useState<number>();
  const [error, setError] = useState("");
  const work = async (f: () => Promise<unknown>) => {
    setError("");
    try {
      await f();
    } catch (e) {
      setError((e as Error).message);
    }
    setPercent(undefined);
    await queries.invalidateQueries({ queryKey: ["boot-files"] });
  };
  const upload = (files: File[]) =>
    work(async () => {
      for (const f of files) await send(`/boot-files?name=${encodeURIComponent(f.name)}`, f, setPercent);
    });
  return (
    <Panel
      title="Boot files (TFTP)"
      className="mt-4"
      about={texts.bootFiles}
      actions={
        <>
          <input
            ref={chosen}
            type="file"
            multiple
            hidden
            aria-label="Boot files"
            onChange={(e) => {
              const files = [...(e.target.files ?? [])];
              e.target.value = ""; // the same file can be chosen again
              void upload(files);
            }}
          />
          <Button disabled={percent !== undefined} onClick={() => chosen.current?.click()}>
            <Upload size={16} aria-hidden /> {percent === undefined ? "Upload" : `${percent}%`}
          </Button>
        </>
      }
    >
      {error && <div className="p-4"><Notice tone="bad">{error}</Notice></div>}
      <Table head={["File", "Size", "Changed", ""]} empty={data?.interfaces.length ? `No files. The TFTP server answers on ${data.interfaces.join(", ")}.` : "No files. The TFTP server is off until a DHCP server uses it."}>
        {(data?.files ?? []).map((f) => (
          <tr key={f.name}>
            <Cell className="font-mono">{f.name}</Cell>
            <Cell>{bytes(f.size)}</Cell>
            <Cell>{when(f.changed)}</Cell>
            <Cell className="text-right">
              <IconButton label={`Delete ${f.name}`} onClick={() => void work(() => take(client.DELETE("/boot-files", { params: { query: { name: f.name } } })))}>
                <Trash2 size={16} />
              </IconButton>
            </Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}
