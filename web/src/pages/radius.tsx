import { useQuery } from "@tanstack/react-query";
import { Download, Plus } from "lucide-react";
import { type FormEvent, useState } from "react";
import { type Config, base, client, samePath, take, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import { Editor, ended, expiresField, type Field, Input, type Item } from "../form";
import { Button, Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { deviceFields } from "./access";
import { descriptionField, nameColumn, nameField, names } from "./collections";
import { fixedObjects } from "../objects";
import { live as onFirewall } from "../scope";

const settings: Field[] = [
  { key: "enabled", label: "Run the RADIUS server", type: "check" },
  { key: "from", label: "Zones with the access points and switches", type: "list", only: true, options: names("zones") },
];

const clientFields: Field[] = [
  nameField,
  descriptionField,
  { key: "address", label: "Address", options: fixedObjects, placeholder: "192.168.1.10", help: "Its IP address, or a network with several, such as 192.168.1.0/28. With a controller this is often still the address of each access point" },
  { key: "secret", label: "Secret", help: "Enter the same one there. It is not shown again after saving" },
];

const accountFields: Field[] = [
  { key: "name", label: "Name", help: "To join with. Letters, digits, dots, dashes, underscores and @" },
  descriptionField,
  { key: "password", label: "Password", help: "Only for the network, so not the one for signing in to the firewall. It is not shown again after saving. Type a new one if it is lost" },
  { key: "user", label: "Belongs to", type: "choice", none: "Nobody", options: (c) => c.users.map((u) => ({ value: u.name })), help: "Policies for this user then apply to the devices that join with this account" },
  { key: "vlan", label: "VLAN", type: "number", placeholder: "the one of the access point or switch" },
  expiresField,
  { key: "disabled", label: "Turn off without deleting", type: "check" },
];

/** Makes a password that is easy to type. */
const password = () => {
  const letters = "abcdefghijkmnpqrstuvwxyz23456789"; // 32, so that each is as likely
  const s = [...crypto.getRandomValues(new Uint8Array(20))].map((n) => letters[n % 32]).join("");
  return s.match(/.{5}/g)!.join("-");
};

function Settings() {
  const { data } = useDraft();
  const edit = useEdit();
  const [item, setItem] = useState<Item | null>(null);
  if (!data) return null;
  const now = item ?? ((data.config.radius ?? {}) as Item);
  const save = (e: FormEvent) => {
    e.preventDefault();
    void edit.mutateAsync((c) => void (c.radius = now)).then(() => setItem(null), () => {});
  };
  return (
    <Panel title="Settings">
      <form className="max-w-2xl space-y-5 p-5" onSubmit={save}>
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        {settings.map((f) => (
          <Input
            key={f.key}
            field={f}
            item={now}
            config={data.config}
            onChange={(v) => setItem({ ...now, [f.key]: v })}
            problems={data.problems.filter((p) => samePath(p.path, ["radius", f.key])).map((p) => p.message)}
          />
        ))}
        <div className="flex justify-end gap-2">
          {item && <Button onClick={() => setItem(null)}>Undo</Button>}
          <Button look="main" type="submit" disabled={!item || edit.isPending}>
            Save to draft
          </Button>
        </div>
      </form>
    </Panel>
  );
}

function Live() {
  const s = useQuery({ queryKey: ["radius"], queryFn: () => take(client.GET("/status/radius")), refetchInterval: 5000, enabled: onFirewall });
  const draft = useDraft().data;
  const edit = useEdit();
  const { operate } = useRights();
  const [adding, setAdding] = useState<Item | null>(null);
  if (!s.data?.enabled) return s.error ? <Notice tone="bad">{s.error.message}</Notice> : null;
  const listed = new Set(draft?.config.devices.flatMap((d) => d.macs ?? []).map((m) => m.toLowerCase().replaceAll("-", ":")));
  return (
    <div className="mb-10 space-y-5">
      {s.error && <Notice tone="bad">{s.error.message}</Notice>}
      {!s.data.running && <Notice tone="bad">The RADIUS server does not answer. Nobody can join with an account now.</Notice>}
      <Panel title="Set up">
        <dl className="space-y-4 p-5 text-sm">
          <div>
            <dt className="text-soft">On the access point or switch</dt>
            <dd className="mt-1">
              Choose WPA2 or WPA3 Enterprise, or 802.1X on a switch. The RADIUS server is the address of this firewall on that network, port 1812, and 1813 for accounting. Use the secret you chose for it above.
            </dd>
          </div>
          <div>
            <dt className="text-soft">On a phone or laptop</dt>
            <dd className="mt-1">
              Join with the name and password of an account, by PEAP with MSCHAPv2. The device must trust the certificate of this firewall. If it asks for a domain, enter <span className="font-mono">{s.data.server}</span>.
            </dd>
            <dd className="mt-3">
              <a className="az-btn az-btn--secondary" href={`${base}/vpn/ca`} download="ng-firewall-ca.pem">
                <Download size={16} /> Certificate
              </a>
            </dd>
          </div>
        </dl>
      </Panel>
      <Panel title="Connected now">
        <Table head={["Account", "User", "Hardware address", "Addresses", "Through", "VLAN", "Since"]} empty="Nobody joined yet.">
          {s.data.connected.map((x) => (
            <tr key={x.mac}>
              <Cell>{x.account ?? draft?.config.devices.find((d) => d.macs?.some((m) => m.toLowerCase().replaceAll("-", ":") === x.mac))?.name ?? "—"}</Cell>
              <Cell>{x.user ?? "—"}</Cell>
              <Cell className="font-mono">{x.mac}</Cell>
              <Cell>
                <Words of={x.addresses} any="—" />
              </Cell>
              <Cell>{x.client}</Cell>
              <Cell>{x.vlan ?? "—"}</Cell>
              <Cell className="whitespace-nowrap">{when(x.since)}</Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      <Panel title="Last answers">
        <Table head={["Time", "Who", "Through", "Answer", ""]} empty="No access point or switch has asked yet.">
          {s.data.recent.slice(0, 20).map((x, i) => (
            <tr key={i}>
              <Cell className="whitespace-nowrap">{when(x.time)}</Cell>
              <Cell>
                {x.account} <span className="font-mono text-soft">{x.mac}</span>
              </Cell>
              <Cell>{x.client}</Cell>
              <Cell>{x.accepted ? <Tag>let in</Tag> : x.reason}</Cell>
              <Cell className="w-0 py-1">
                {operate && !x.accepted && !x.account && x.mac && !listed.has(x.mac) && (
                  <Button look="quiet" onClick={() => setAdding({ name: `device-${x.mac!.slice(9).replaceAll(":", "")}`, macs: [x.mac], admit: true })}>
                    <Plus size={16} /> Let in
                  </Button>
                )}
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      {adding && draft && (
        <Editor title="Let a device in" fields={deviceFields} initial={adding} config={draft.config} keyField="name" taken={draft.config.devices.map((d) => d.name)} onClose={() => setAdding(null)} onSave={(item) => edit.mutateAsync((c) => void c.devices.push(item as Config["devices"][number]))} />
      )}
    </div>
  );
}

export function RadiusPage() {
  return (
    <>
      <PageHead title="Wi-Fi accounts" about="Access points and switches ask this firewall who may join. Each person has a name and password of their own, which you can end without changing anything for the others." />
      <div className="mb-10">
        <Settings />
      </div>
      <CollectionPage
        name="networkAccounts"
        minor
        noun="account"
        title="Accounts"
        about="Who may join. One account can be used on several devices."
        empty="No accounts yet."
        fresh={() => ({ name: "", password: password() })}
        columns={[
          nameColumn,
          { head: "User", cell: (i) => String(i.user ?? "—") },
          { head: "VLAN", cell: (i) => String(i.vlan ?? "—") },
          { head: "Ends", cell: (i) => (i.expires ? ended(i.expires) ? <Tag>ended</Tag> : when(String(i.expires)) : "never") },
        ]}
        fields={accountFields}
      />
      <div className="mt-10">
        <CollectionPage
          name="radiusClients"
          minor
          noun="access point or switch"
          title="Access points and switches"
          about="Only these may ask the RADIUS server."
          empty="No access points or switches yet."
          fresh={() => ({ name: "", address: "", secret: password() })}
          columns={[
            nameColumn,
            { head: "Address", cell: (i) => <span className="font-mono">{String(i.address)}</span> },
          ]}
          fields={clientFields}
        />
      </div>
      {onFirewall && (
        <div className="mt-10">
          <Live />
        </div>
      )}
    </>
  );
}
