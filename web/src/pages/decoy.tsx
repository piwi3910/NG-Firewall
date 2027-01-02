import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { inNetwork, parseIp } from "../addr";
import { client, type Config, take, useAction, useDraft, useRights } from "../api";
import { Feature, turn } from "../feature";
import type { Field } from "../form";
import { Help } from "../help";
import { type Net, useNetworks } from "../networks";
import { outsideZones, ports } from "../objects";
import { RuleDialog, type Seen } from "../rule";
import type { components } from "../schema";
import { live as onFirewall, scope } from "../scope";
import { Button, Cell, Dialog, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { addressObjects } from "./collections";
import { Section } from "./system";
import { texts } from "../texts/decoy";

/** Another router gives the firewall its address there, so the network is not in the configuration. */
const behind = (c: Config) => c.interfaces.filter((i) => i.mode === "dhcp" && ["ethernet", "vlan", "bridge", "bond", "wifi"].includes(i.type));

const settings = (config: Config, networks: Net[]): Field[] => [
  {
    key: "addresses",
    label: "Decoy addresses",
    // Nobody can look around in a bridge without members, such as the one for apps.
    net: { free: true, only: "ipv4", from: (n) => n.interface !== undefined && !config.interfaces.some((i) => i.name === n.interface && i.type === "bridge" && !i.members?.length) },
    type: "list",
    placeholder: "192.168.1.250",
    help: texts.addresses,
    then: (v) => {
      const at = networks.find((n) => n.learned && (v as string[] | undefined)?.some((a) => inNetwork(n.range, parseIp(a))));
      return at ? { interface: at.interface } : {};
    },
  },
  {
    key: "interface",
    label: "Interface for routed subnets",
    type: "choice",
    none: "None",
    options: (c) => ports(c, behind(c)),
    show: () => behind(config).length > 0,
    help: texts.interface,
  },
  {
    key: "services",
    label: "Emulated services",
    type: "list",
    only: true,
    any: "All services",
    options: () => [
      { value: "ftp", label: "FTP (21)" },
      { value: "ssh", label: "SSH (22)" },
      { value: "telnet", label: "Telnet (23)" },
      { value: "http", label: "HTTP (80)" },
      { value: "https", label: "HTTPS (443)" },
      { value: "smb", label: "SMB (445)" },
      { value: "mssql", label: "SQL Server (1433)" },
      { value: "mysql", label: "MySQL (3306)" },
      { value: "rdp", label: "RDP (3389)" },
      { value: "vnc", label: "VNC (5900)" },
      { value: "http-alt", label: "HTTP (8080)" },
    ],
    help: texts.services,
  },
  { key: "exceptions", label: "Exempt senders", type: "list", only: true, any: "None", options: addressObjects, help: texts.exceptions },
];

type Sender = components["schemas"]["HoneypotSender"];

const unique = (l: string[]) => [...new Set(l)];

/** Each service that a sender connected to, and what it did there. */
function Hits({ of: s, onClose }: { of: Sender; onClose: () => void }) {
  return (
    <Dialog title={`Hits of ${s.name ?? s.address}`} about={texts.hits} wide onClose={onClose}>
      <Table sorts head={["Decoy", "Service", "Attempted", "Hits", "First", "Last"]} empty="No hits.">
        {s.hits.map((h) => (
          <tr key={`${h.address} ${h.decoy} ${h.port}`}>
            <Cell className="font-mono">{h.decoy}</Cell>
            <Cell sort={h.port} className="whitespace-nowrap">{h.service} <span className="text-soft">{h.port}</span></Cell>
            <Cell>{h.tried.length ? h.tried.map((t) => <p key={t} className="font-mono text-xs break-all">{t}</p>) : "—"}</Cell>
            <Cell sort={h.count}>{h.count.toLocaleString()}</Cell>
            <Cell sort={h.first} className="whitespace-nowrap">{when(h.first)}</Cell>
            <Cell sort={h.last} className="whitespace-nowrap">{when(h.last)}</Cell>
          </tr>
        ))}
      </Table>
    </Dialog>
  );
}

function Senders({ config }: { config: Config }) {
  const s = useQuery({ queryKey: ["honeypot"], queryFn: () => take(client.GET("/status/honeypot")), refetchInterval: 5000, enabled: onFirewall });
  const forget = useAction((sender: string) => take(client.DELETE("/status/honeypot/{sender}", { params: { path: { sender } } })));
  const isolate = useAction((address: string) => take(client.POST("/status/quarantine", { body: { address, text: "Connected to the honeypot" } })));
  const { operate } = useRights();
  const [params, setParams] = useSearchParams();
  const [rule, setRule] = useState<Seen>();
  const senders = s.data?.senders ?? [];
  const asked = params.get("sender");
  const open = senders.find((x) => asked && (x.address === asked || x.mac === asked));
  const show = (sender?: string) => setParams((p) => (sender ? p.set("sender", sender) : p.delete("sender"), p), { replace: true });
  const out = [...outsideZones(config)][0];
  const error = s.error ?? forget.error ?? isolate.error;
  const objects = config.addresses.filter((a) => a.type === "honeypot").map((a) => a.name);
  const used = config.policies.filter((p) => !p.disabled && p.sources?.some((n) => objects.includes(n)));
  return (
    <>
      {error && <Notice tone="bad">{error.message}</Notice>}
      {s.data?.enabled && !s.data.answers && <Notice tone="bad">The decoys do not answer. The log has the reason.</Notice>}
      <Panel
        title="Senders"
        about={texts.senders}
        className="mb-4"
        state={used.length > 0 && <Tag tone="good">{used.length === 1 ? `Policy ${used[0]!.name}` : `${used.length} policies`}</Tag>}
        actions={
          operate && (
            <>
              <Help title="Create policy for all senders" about={texts.policy} />
              <Button onClick={() => setRule({ honeypot: true, from: senders.find((x) => x.zone)?.zone, to: out })}>Create policy for all senders</Button>
            </>
          )
        }
      >
        <Table sorts head={["Sender", "Zone", "Services", "Attempted", "Hits", "First", "Last", ""]} empty={s.data ? "No connections to the honeypot in the last 30 days." : "Loading…"}>
          {senders.map((x) => {
            const tried = unique(x.hits.flatMap((h) => h.tried));
            return (
              <tr key={x.mac ?? x.address}>
                <Cell>
                  <button type="button" className="text-left text-link hover:underline" onClick={() => show(x.address)}>
                    {x.name ?? <span className="font-mono">{x.address}</span>}
                  </button>{" "}
                  {x.quarantined && <Tag tone="warn">Quarantined</Tag>}
                  <p className="font-mono text-xs text-soft">{[x.name && x.address, x.mac].filter(Boolean).join("  ")}</p>
                </Cell>
                <Cell>{x.zone ?? "—"}</Cell>
                <Cell>{unique(x.hits.map((h) => h.service)).join(", ")}</Cell>
                <Cell>
                  {tried.slice(0, 2).map((t) => <p key={t} className="max-w-xs truncate font-mono text-xs">{t}</p>)}
                  {tried.length > 2 && <p className="text-xs text-soft">{tried.length - 2} more</p>}
                  {!tried.length && "—"}
                </Cell>
                <Cell sort={x.count}>{x.count.toLocaleString()}</Cell>
                <Cell sort={x.first} className="whitespace-nowrap">{when(x.first)}</Cell>
                <Cell sort={x.last} className="whitespace-nowrap">{when(x.last)}</Cell>
                <Cell className="w-0 py-1">
                  <div className="flex justify-end gap-2">
                    {operate && <Button aria-label={`Create a policy for ${x.name ?? x.address}`} onClick={() => setRule({ from: x.zone, to: out, device: x.address, deviceName: x.name })}>Create policy</Button>}
                    {operate && config.quarantine?.enabled && !x.quarantined && <Button aria-label={`Quarantine ${x.name ?? x.address}`} disabled={isolate.isPending} onClick={() => isolate.mutate(x.address)}>Quarantine</Button>}
                    {operate && <Button aria-label={`Remove ${x.name ?? x.address}`} disabled={forget.isPending} onClick={() => forget.mutate(x.address)}>Remove</Button>}
                  </div>
                </Cell>
              </tr>
            );
          })}
        </Table>
      </Panel>
      {open && <Hits of={open} onClose={() => show()} />}
      {rule && <RuleDialog seen={rule} onClose={() => setRule(undefined)} />}
    </>
  );
}

export function Decoy() {
  const draft = useDraft();
  const { networks } = useNetworks();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const d = config.decoy;
  const reacts = config.quarantine?.enabled && config.quarantine.rules?.some((r) => !r.disabled && r.action !== "alert" && r.triggers.includes("decoy"));
  return (
    <>
      <PageHead title="Honeypot" about={texts.honeypot} />
      <Feature
        title="Honeypot decoys"
        part="decoy"
        value={d?.enabled ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: texts.off },
          { value: "on", label: "On", about: texts.on },
        ]}
        onChange={(c, v) => turn(c, "decoy", v === "on")}
      >
        {d?.enabled && !d.addresses?.length && <Notice tone="info">Add an address under Settings.</Notice>}
        <p className="text-sm text-soft">
          {reacts ? "A device that connects also goes into quarantine. " : "No quarantine rule acts on it. To change that, add a rule with the trigger decoy. "}
          <Link to="/quarantine" className="text-link">
            Open quarantine
          </Link>
        </p>
      </Feature>
      {scope.kind !== "shared" && <Senders config={config} />}
      <Section part={{ key: "decoy", title: "Settings", fields: settings(config, networks) }} config={config} />
    </>
  );
}
