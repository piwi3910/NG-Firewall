import { useQuery } from "@tanstack/react-query";
import { Download, Plus } from "lucide-react";
import { useState } from "react";
import { renderSVG } from "uqr";
import type { components } from "../schema";
import { type Config, type Problem, client, take, useAction, useDraft, useRights } from "../api";
import { users } from "../objects";
import { type Field, Input, type Item, useNaming } from "../form";
import { Button, CopyButton, Dialog, Notice, Panel, when } from "../ui";

type Schemas = components["schemas"];

const usePhones = () => useQuery({ queryKey: ["phones"], queryFn: () => take(client.GET("/vpn/phones")), refetchInterval: 15000 });

const guest = (i: Item) => i.who === "guest";

const fields = (zone: string): Field[] => [
  { key: "name", label: "Name", placeholder: "anna-phone", help: "Letters, digits, dashes and underscores" },
  { key: "who", label: "Whose is it?", type: "choice", options: () => [{ value: "own", label: "Mine, or of someone in the family or company" }, { value: "guest", label: "A guest" }] },
  {
    key: "days",
    label: "How long may the guest connect?",
    type: "choice",
    options: () => [
      { value: "1", label: "1 day" },
      { value: "3", label: "3 days" },
      { value: "7", label: "1 week" },
      { value: "30", label: "30 days" },
      { value: "90", label: "90 days" },
    ],
    help: "You can change the end later",
    show: guest,
  },
  {
    key: "reach",
    label: "What may the guest use?",
    type: "choice",
    options: () => [
      { value: "internet", label: "Only the internet connection" },
      { value: "home", label: `The same as devices in the zone ${zone}` },
    ],
    show: guest,
  },
  { key: "user", label: "User", type: "choice", none: "Nobody in particular", options: users, help: "Policies can name this user. A disabled user loses access", show: (i) => !guest(i) },
  { key: "address", label: "Internet name or address of this firewall", placeholder: "home.example.com", help: "The device connects to it from outside" },
];

/** Shows the settings of a new device. They exist nowhere else. */
function Scan({ made, expires, onClose }: { made: Schemas["VpnClient"]; expires?: string; onClose: () => void }) {
  const text = made.config ?? "";
  return (
    <Dialog title={`Connect ${made.name}`} onClose={onClose}>
      <div className="space-y-5">
        <ol className="list-decimal space-y-1 pl-5">
          <li>Install the app WireGuard from the app store.</li>
          <li>Tap + and choose to scan a QR code.</li>
          <li>Scan this code and turn the tunnel on.</li>
        </ol>
        <img alt="QR code for the WireGuard app" className="mx-auto w-full max-w-80 rounded-md" src={`data:image/svg+xml,${encodeURIComponent(renderSVG(text, { border: 2 }))}`} />
        <Notice tone="warn">This is shown only once. Whoever has it can connect as this device.</Notice>
        <p className="text-sm text-soft">It works at once{expires ? ` and until ${when(expires)}` : ""}. On a computer, import the file in the WireGuard app instead.</p>
        <div className="flex flex-wrap justify-end gap-2">
          <CopyButton text={text} />
          <a className="az-btn az-btn--secondary" href={`data:text/plain;charset=utf-8,${encodeURIComponent(text)}`} download={`${made.name.slice(0, 15)}.conf`}>
            <Download size={16} /> Download
          </a>
          <Button look="main" onClick={onClose}>
            Done
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

function AddPhone({ now, config, onClose }: { now: Schemas["PhoneVpn"]; config: Config; onClose: () => void }) {
  const [item, setItem] = useState<Item>({ name: "", who: "own", days: "3", reach: "internet", address: now.address ?? "" });
  const [end, setEnd] = useState<string>();
  const naming = useNaming({ of: "vpnPeers", config, taken: config.interfaces.flatMap((i) => i.wireguard?.peers ?? []).map((x) => x.name) });
  const add = useAction((i: Item) => {
    const expires = guest(i) ? `${new Date(Date.now() + Number(i.days) * 86400000).toISOString().slice(0, 19)}Z` : undefined;
    setEnd(expires);
    return take(
      client.POST("/vpn/phones", {
        body: {
          name: naming.name(i),
          user: guest(i) ? undefined : (i.user as string) || undefined,
          expires,
          reach: guest(i) ? (i.reach as "home" | "internet") : "home",
          address: String(i.address ?? "").trim() || undefined,
        },
      }),
    );
  });
  if (add.data) return <Scan made={add.data} expires={end} onClose={onClose} />;
  const problems = (add.error as { problems?: Problem[] } | null)?.problems ?? [];
  return (
    <Dialog title="Add phone" onClose={onClose}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate(item);
        }}
      >
        {add.error && <Notice tone="bad">{[add.error.message, ...problems.map((p) => p.message)].join(". ")}</Notice>}
        {fields(now.zone ?? "")
          .filter((f) => f.show?.(item) ?? true)
          .map((f) => {
            const input = (f: Field, shown: Item) => <Input key={f.key} field={f} item={shown} config={config} onChange={(v) => setItem({ ...item, [f.key]: v })} />;
            return f.key === "name" ? naming.wrap(f, item, input) : input(f, item);
          })}
        {now.warnings.map((w) => (
          <Notice key={w} tone="warn">
            {w}.
          </Notice>
        ))}
        <div className="flex justify-end gap-2 border-t border-line pt-5">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={add.isPending || !naming.name(item) || !item.address}>
            Show the QR code
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function PhonePanel() {
  const phones = usePhones();
  const draft = useDraft();
  const { operate } = useRights();
  const [open, setOpen] = useState(false);
  if (!operate) return null;
  return (
    <Panel>
      <div className="flex flex-wrap items-center justify-between gap-4 p-5">
        <div className="min-w-0 flex-1 basis-72">
          <h2 className="font-semibold">Phones and laptops</h2>
          <p className="mt-1 text-sm text-soft">
            Scan a code, and the device reaches your network from anywhere. Guests can get access that ends by itself. Adding one works at once, without a commit, and leaves the draft of others alone.
          </p>
          {phones.error && <p className="mt-1 text-sm text-bad">{phones.error.message}</p>}
        </div>
        <Button disabled={!phones.data || !draft.data} onClick={() => setOpen(true)}>
          <Plus size={16} /> Add phone
        </Button>
      </div>
      {open && phones.data && draft.data && <AddPhone now={phones.data} config={draft.data.config} onClose={() => setOpen(false)} />}
    </Panel>
  );
}
