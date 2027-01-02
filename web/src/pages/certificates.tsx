import { useQuery } from "@tanstack/react-query";
import { Download, Pencil, RefreshCw, ShieldOff } from "lucide-react";
import { type FormEvent, type ReactNode, useContext, useRef, useState } from "react";
import { base, client, type Config, take, useAction, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, UsedIn, Words } from "../collection";
import { Editor, type Field, Input, type Item } from "../form";
import { Making, making } from "../making";
import type { components } from "../schema";
import { live as onFirewall } from "../scope";
import { Link } from "react-router";
import { Button, Cell, Dialog, IconButton, Notice, Panel, Pick, Table, Tag, when } from "../ui";
import { names } from "./collections";
import { descriptionField, is, nameColumn, nameField } from "./publish";

type Provider = components["schemas"]["DnsProvider"];
type Account = NonNullable<Config["dnsAccounts"]>[number];

// ---- the authority ----

/** Authorities with ACME. The others give a key ID and a key to people with an account there. */
const services = [
  { value: "", label: "Let's Encrypt" },
  { value: "https://acme-staging-v02.api.letsencrypt.org/directory", label: "Let's Encrypt, for trying out (browsers do not trust it)" },
  { value: "https://acme.zerossl.com/v2/DV90", label: "ZeroSSL", keys: true },
  { value: "https://dv.acme-v02.api.pki.goog/directory", label: "Google Trust Services", keys: true },
  { value: "https://acme.ssl.com/sslcom-dv-ecc", label: "SSL.com", keys: true },
  { value: "https://acme-api.actalis.com/acme/directory", label: "Actalis", keys: true },
];
const own = "own";
const hostOf = (s: string) => (URL.canParse(s) ? new URL(s).host : s);
const serviceOf = (directory = "") => services.find((a) => a.value === directory)?.label.split(",")[0] ?? hostOf(directory);
const authorityOf = (c: Config) => serviceOf(c.acme?.directory);
type Known = NonNullable<Config["authorities"]>[number];
const known = (c: Config, type: Known["type"]) => (c.authorities ?? []).filter((a) => a.type === type);

const emailField: Field = { key: "email", label: "Email address", help: "Optional. The authority may write to it about your account" };
const terms = (directory?: string) => ({
  key: "acceptTerms",
  label: "I accept the terms of the authority",
  type: "check" as const,
  help: directory ? "They are on its website" : "For Let's Encrypt: letsencrypt.org/repository",
});

function Authority({ config, onClose }: { config: Config; onClose: () => void }) {
  const edit = useEdit();
  const now = config.acme ?? {};
  return (
    <Editor
      title="Standard authority"
      fields={acmeFields("After a change, all certificates that name no other authority are requested from there")}
      initial={acmeIn(now)}
      config={config}
      path={["acme"]}
      onClose={onClose}
      onSave={async (i) => {
        await edit.mutateAsync((c) => void (c.acme = acmeOut(i)));
      }}
    />
  );
}

/** The account at an ACME authority. Its address is a choice of its own in the form. */
function acmeFields(help?: string, show: (i: Item) => boolean = () => true): Field[] {
  const keys = (i: Item) => show(i) && (i.service === own || Boolean(services.find((a) => a.value === (i.service ?? ""))?.keys));
  return [
    { key: "service", label: "Authority", type: "choice", none: "Let's Encrypt", options: () => [...services.slice(1), { value: own, label: "Another one, or a server in your company" }], help, show },
    { key: "directory", label: "Its ACME address", placeholder: "https://ca.example.com/acme/directory", show: (i) => show(i) && i.service === own },
    { key: "externalKeyId", label: "Key ID", help: "You find it in your account at the authority, often under ACME or EAB", show: keys },
    { key: "externalKey", label: "Key", type: "password", help: "The HMAC key that goes with it", show: keys },
    { ...emailField, show },
    { ...terms("x"), help: "For Let's Encrypt: letsencrypt.org/repository. Others have theirs on their website", show },
  ];
}
const acmeIn = (i: Item): Item => ({ ...i, service: services.some((a) => a.value === (i.directory ?? "")) ? i.directory : own });
const acmeOut = ({ service, directory, ...rest }: Item): Item => {
  const to = service === own ? directory : service;
  return { ...rest, ...(to ? { directory: String(to) } : {}) };
};

const keyField: Field = {
  key: "keyType",
  label: "Kind of key",
  type: "choice",
  none: "Elliptic curve, 256 bits",
  more: true,
  options: () => [
    { value: "ec384", label: "Elliptic curve, 384 bits" },
    { value: "rsa2048", label: "RSA, 2048 bits" },
    { value: "rsa4096", label: "RSA, 4096 bits" },
  ],
  help: "Windows as a VPN client, and old devices, need RSA",
};

const files = [
  { file: "crt", label: "Windows, Mac, Android" },
  { file: "mobileconfig", label: "iPhone, iPad" },
  { file: "pem", label: "Linux, Firefox" },
] as const;

/** The certificate of an own authority, which devices have to trust. */
export const TrustFiles = ({ name }: { name: string }) => (
  <div className="flex flex-wrap gap-2">
    {files.map((f) => (
      <a key={f.file} className="az-btn az-btn--secondary hover:no-underline" href={`${base}/authorities/${encodeURIComponent(name)}/${f.file}`} download>
        <Download size={16} aria-hidden /> {f.label}
      </a>
    ))}
  </div>
);

/** What devices need to trust the certificate that a service shows. Without one, the firewall made it. */
export function Trust({ config, certificate, brief }: { config: Config; certificate?: string; /** One button, or nothing. */ brief?: boolean }) {
  const x = config.certificates?.find((c) => c.name === certificate);
  const own = x?.challenge === "own-authority" && x.authority;
  if (own && !brief) return <TrustFiles name={own} />;
  if (x && !own) return brief ? null : <p className="text-sm text-soft">{x.challenge === "self-signed" ? "It is self-signed, so each device has to accept it." : "Devices that know its authority need nothing more."}</p>;
  return (
    <a className="az-btn az-btn--secondary" href={own ? `${base}/authorities/${encodeURIComponent(own)}/crt` : `${base}/vpn/ca`} download={own ? true : "kuvryn-guard-ca.pem"}>
      <Download size={16} aria-hidden /> Certificate
    </a>
  );
}

/** Makes a certificate for a device, for websites that ask for one. */
function DeviceCertificate({ authority }: { authority: string }) {
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const make = useAction(async () => {
    const file = await take(client.POST("/authorities/{name}/client-certificate", { params: { path: { name: authority } }, body: { name, password, days: 397 }, parseAs: "blob" }));
    const a = document.createElement("a");
    a.href = URL.createObjectURL(file as unknown as Blob);
    a.download = `${name.replace(/[^\w.-]+/g, "-")}.p12`;
    a.click();
    URL.revokeObjectURL(a.href);
  });
  return (
    <details>
      <summary className="cursor-pointer font-medium">Client certificate for a device (mTLS)</summary>
      <div className="mt-3 flex flex-wrap items-end gap-3">
        <label className="min-w-40 flex-1">Device or person<input className="field mt-1" value={name} maxLength={64} placeholder="laptop-anna" onChange={(e) => setName(e.target.value)} /></label>
        <label className="min-w-40 flex-1">Password for the file<input className="field mt-1" type="password" autoComplete="new-password" value={password} placeholder="8 characters or more" onChange={(e) => setPassword(e.target.value)} /></label>
        <Button disabled={!name.trim() || password.length < 8 || make.isPending} onClick={() => make.mutate(undefined)}><Download size={16} aria-hidden /> Download .p12</Button>
      </div>
      {make.error && <p className="mt-2 text-bad">{make.error.message}</p>}
      <p className="mt-2 text-xs text-soft">Valid for 397 days. The firewall keeps no copy.</p>
    </details>
  );
}

/** What uses a certificate or an authority, in words. */
const say = ([part, name]: string[]) =>
  ({ policies: `Policy ${name}`, publishedServices: `Policy ${name}`, interfaces: `VPN ${name}`, certificates: `Certificate ${name}`, system: "Web interface", radius: "Wi-Fi accounts", guestAccess: "Guest access", ntp: "Time server", decryption: "SSL inspection" })[part!] ?? part!;

function Authorities() {
  const all = useQuery({ queryKey: ["authorities"], queryFn: () => take(client.GET("/authorities")), refetchInterval: 15000, enabled: onFirewall, retry: false });
  const of = (i: Item) => all.data?.find((x) => x.name === i.name);
  const ours = is("type", "own");
  return (
    <CollectionPage
      part
      name="authorities"
      noun="authority"
      title="More authorities"
      about="For certificates that should come from elsewhere: another service, a server in your company, or this firewall itself."
      empty="None yet. An own authority is handy for devices and names that only exist in your network."
      fresh={() => ({ name: "", type: "own" })}
      convert={{ in: (i) => (i.type === "acme" ? acmeIn(i) : i), out: (i) => (i.type === "acme" ? acmeOut(i) : i) }}
      columns={[
        nameColumn,
        { head: "Kind", cell: (i) => (i.type === "own" ? "This firewall signs" : serviceOf(i.directory as string | undefined)) },
        {
          head: "Valid until",
          live: true,
          cell: (i) => {
            const s = of(i);
            return s ? (
              <>
                {day(s.expires)}
                <p className="text-xs text-soft">{s.subject}</p>
              </>
            ) : (
              <span className="text-soft">—</span>
            );
          },
        },
        { head: "Used in", cell: (i) => <UsedIn collection="authorities" name={String(i.name)} say={say} /> },
      ]}
      note={(i) =>
        i.type === "own" && of(i) ? (
          <div className="space-y-2 text-sm">
            <p>Devices trust its certificates after you installed this file on them:</p>
            <TrustFiles name={String(i.name)} />
            <DeviceCertificate authority={String(i.name)} />
            <p className="text-xs break-all text-soft">Fingerprint (SHA-256): {of(i)!.fingerprint}</p>
          </div>
        ) : null
      }
      fields={[
        {
          key: "type",
          label: "Kind",
          type: "choice",
          options: () => [
            { value: "own", label: "This firewall signs certificates itself" },
            { value: "acme", label: "A service with ACME, such as ZeroSSL" },
          ],
        },
        { ...nameField, help: "Devices show it too, for an authority of this firewall" },
        descriptionField,
        ...acmeFields(undefined, is("type", "acme")),
        { ...keyField, show: ours },
        { key: "chain", label: "Certificate of an authority that you have", type: "file", more: true, show: ours, placeholder: "-----BEGIN CERTIFICATE-----", help: "Such as one that your company made for this firewall. Empty means that the firewall makes one" },
        { key: "key", label: "Its private key", type: "file", more: true, show: ours, placeholder: "-----BEGIN PRIVATE KEY-----", help: "Without a password. It is stored encrypted" },
      ]}
    />
  );
}

// ---- DNS accounts ----

/** Older firewalls that this one manages do not have the list. */
const useProviders = () => useQuery({ queryKey: ["dns-providers"], queryFn: () => take(client.GET("/dns-providers")), staleTime: Infinity, retry: false }).data ?? [];

const providerOptions = (providers: Provider[]) => () =>
  [...providers].sort((a, b) => Number(b.popular ?? false) - Number(a.popular ?? false)).map((p) => ({ value: p.code, label: p.name, group: p.popular ? "Often used" : "All others" }));

/** Settings of a provider are inputs of their own. The configuration has them as a list. */
const mark = "setting ";

/** The inputs that the provider needs. */
function accountFields(p: Provider | undefined): Field[] {
  if (!p) return [];
  const only = is("provider", p.code);
  const input = (s: components["schemas"]["DnsProviderSetting"], key: string, path: string[]): Field => ({
    key,
    path,
    label: s.label + (s.required || s.more || key === "token" ? "" : " (optional)"),
    help: s.help,
    type: s.file ? "file" : s.secret ? "password" : undefined,
    more: s.more,
    show: only,
  });
  return [
    ...(p.code === "rfc2136"
      ? [
          { key: "server", label: "DNS server", placeholder: "192.168.1.5", show: only },
          { key: "keyName", label: "Name of the key", show: only },
          { key: "keyAlgorithm", label: "Algorithm of the key", type: "choice" as const, none: "hmac-sha256", options: () => [{ value: "hmac-sha512" }], show: only },
        ]
      : []),
    ...(p.token ? [input(p.token, "token", ["token"])] : []),
    // A key in a file goes last, because it takes the most room.
    ...[...p.settings].sort((a, b) => Number(a.file ?? false) - Number(b.file ?? false)).map((s) => input(s, mark + s.name, ["settings", s.name])),
  ];
}

const accountIn = (i: Item): Item => {
  const { settings, ...rest } = i;
  return { ...rest, ...Object.fromEntries(((settings as Account["settings"]) ?? []).map((s) => [mark + s.name, s.value || s.secret])) };
};
const accountOut = (providers: Provider[]) => (i: Item): Item => {
  const p = providers.find((x) => x.code === i.provider);
  const settings = Object.entries(i)
    .filter(([k, v]) => k.startsWith(mark) && v)
    .map(([k, v]) => {
      const name = k.slice(mark.length);
      return { name, [p?.settings.find((s) => s.name === name)?.secret ? "secret" : "value"]: v };
    });
  const rest = Object.fromEntries(Object.entries(i).filter(([k]) => !k.startsWith(mark)));
  return settings.length ? { ...rest, settings } : rest;
};

function Accounts() {
  const providers = useProviders();
  const name = (i: Item) => providers.find((p) => p.code === i.provider)?.name ?? String(i.provider);
  return (
    <CollectionPage
      part
      name="dnsAccounts"
      noun="DNS account"
      title="DNS accounts"
      about="Where your domains are managed, so that the firewall can prove them for certificates and keep dynamic DNS names up to date."
      empty="None yet. You can also add one while adding a certificate."
      fresh={() => ({ name: "", provider: "cloudflare" })}
      convert={{ in: accountIn, out: accountOut(providers) }}
      columns={[
        nameColumn,
        { head: "Provider", cell: name },
        { head: "Used by", cell: (i, c) => <Words of={[...(c.certificates ?? []).filter((x) => x.dnsAccount === i.name).map((x) => x.name), ...(c.dynamicDns ?? []).filter((x) => x.account === i.name).map((x) => x.hostname)]} any="—" /> },
      ]}
      fields={[
        { key: "provider", label: "Provider", type: "choice", options: providerOptions(providers) },
        nameField,
        descriptionField,
        ...providers.flatMap(accountFields),
      ]}
    />
  );
}

// ---- certificates ----

const internet = (c: Config) => (c.zones.find((z) => /^(outside|wan|internet)/i.test(z.name)) ?? (c.zones.length === 1 ? c.zones[0] : undefined))?.name ?? "";
const accounts = (c: Config) => (c.dnsAccounts ?? []).map((x) => ({ value: x.name }));
const domainsField: Field = { key: "domains", label: "Domain names", type: "list", placeholder: "www.example.com or *.example.com", help: "The first one is the main name. *.example.com covers every name below example.com" };
const uploadFields: Field[] = [
  { key: "chain", label: "Certificate", type: "file", placeholder: "-----BEGIN CERTIFICATE-----", help: "With the certificates of its issuers, if you got any. The order does not matter" },
  { key: "key", label: "Private key", type: "file", placeholder: "-----BEGIN PRIVATE KEY-----", help: "Without a password. It is stored encrypted" },
];

/** A free name, from words that may not fit. */
const free = (wish: string, taken: string[]) => {
  const base = wish.replace(/^\*\./, "").replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^[^A-Za-z]+/, "").slice(0, 28) || "certificate";
  for (let n = 1; ; n++) {
    const name = n === 1 ? base : `${base}-${n}`;
    if (!taken.includes(name)) return name;
  }
};

const another = " another"; // not the name of an account

const newOwn = " own"; // not the name of an authority

/** Fills in a certificate and its key from one file, such as those of Windows. */
function FromFile({ onRead }: { onRead: (parts: { chain: string; key: string }) => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [password, setPassword] = useState("");
  const [says, setSays] = useState("");
  const read = async () => {
    try {
      const bytes = new Uint8Array(await file!.arrayBuffer());
      let text = "";
      for (const b of bytes) text += String.fromCharCode(b);
      const got = await take(client.POST("/certificates/read", { body: { file: btoa(text), password } }));
      onRead(got);
      setSays(`For ${got.names.join(", ") || "no name"}, valid until ${when(got.expires)}`);
    } catch (e) {
      setSays((e as Error).message);
    }
  };
  return (
    <details>
      <summary className="cursor-pointer text-sm font-medium">I have one .pfx or .p12 file</summary>
      <div className="mt-4 flex flex-wrap items-end gap-3">
        <label className="text-sm">
          <span className="mb-1 block">File</span>
          <input type="file" className="field" accept=".pfx,.p12,.pem" onChange={(e) => (setSays(""), setFile(e.target.files?.[0] ?? null))} />
        </label>
        <label className="text-sm">
          <span className="mb-1 block">Its password</span>
          <input type="password" autoComplete="new-password" className="field" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <Button disabled={!file} onClick={() => void read()}>
          Read it
        </Button>
      </div>
      {says && <p className="mt-2 text-sm text-soft">{says}</p>}
    </details>
  );
}

/** Adds a certificate in steps: where it comes from, how to prove the names, and with what. */
function AddCertificate({ config, onClose, onDone }: { config: Config; onClose: () => void; onDone: (name: string) => void }) {
  const edit = useEdit();
  const providers = useProviders();
  const [step, setStep] = useState(0);
  const [error, setError] = useState("");
  const [shown, setShown] = useState<Item>({ source: "request", domains: (useContext(Making)?.with?.domains as string[] | undefined) ?? [], challenge: "", zone: internet(config), dnsAccount: accounts(config)[0]?.value ?? another });
  // What the inputs hold now, also before the next render.
  const latest = useRef(shown);
  const [account, setAccount] = useState<Item>({ provider: "" });
  const [acme, setAcme] = useState<Item>({});
  const view = (item: Item) => {
    const domains = (item.domains as string[]) ?? [];
    return { item, domains, wild: domains.some((d) => d.startsWith("*.")), upload: item.source === "upload", asks: item.source === "request", adding: item.challenge === "dns" && item.dnsAccount === another };
  };
  const { item, domains, wild, upload, asks, adding } = view(shown);
  const provider = providers.find((p) => p.code === account.provider);
  const taken = (config.certificates ?? []).map((x) => x.name);
  const wishFor = (x: ReturnType<typeof view>) => free(x.upload ? "uploaded" : (x.domains[0] ?? ""), taken);
  const wish = wishFor(view(shown));
  const set = (change: Item) => {
    setError("");
    latest.current = { ...latest.current, ...change };
    setShown(latest.current);
  };
  const input = (f: Field, of = item, change: (key: string, v: unknown) => void = (key, v) => set({ [key]: v })) => <Input key={f.key} field={f} item={of} config={config} onChange={(v) => change(f.key, v)} />;
  const forAccount = (f: Field) => input(f, account, (key, v) => (setError(""), setAccount((a) => (key === "provider" ? { provider: v } : { ...a, [key]: v }))));
  const wanted = accountFields(provider);

  const missing = ({ item, domains, upload, asks, adding }: ReturnType<typeof view>) => {
    if (step === 0) {
      if (upload) return !item.chain ? "Choose or paste the certificate" : !item.key ? "Choose or paste the private key" : "";
      if (asks && !domains.length) return "Enter at least one name";
      return domains.length ? "" : "Enter at least one name or address";
    }
    if (step === 1) return item.challenge ? "" : "Choose a way";
    if (item.challenge !== "dns" && !item.zone) return "Choose the zone of the internet";
    if (adding && !provider) return "Choose your DNS provider";
    if (adding) {
      const empty = wanted.find((f) => (f.key === "token" || f.key === "server" || f.key === "keyName" || provider?.settings.some((s) => s.required && mark + s.name === f.key)) && !account[f.key]);
      if (empty) return `Enter: ${empty.label}`;
    }
    return item.authority || config.acme?.acceptTerms || acme.acceptTerms ? "" : "Accept the terms of the authority";
  };
  const next = async (e: FormEvent) => {
    e.preventDefault();
    e.stopPropagation(); // it can be on top of another form
    // A list takes the typed value when it loses the focus.
    (document.activeElement as HTMLElement | null)?.blur();
    const now = view(latest.current);
    const { item, domains, wild, upload, asks, adding } = now;
    const why = missing(now);
    if (why) return setError(why);
    const name = String(item.name || wishFor(now));
    if (taken.includes(name)) return setError(`${name} already exists`);
    if (asks && step < 2) {
      if (step === 0) set({ challenge: wild ? "dns" : item.challenge });
      return setStep(step + 1);
    }
    try {
      await edit.mutateAsync((c) => {
        if (upload) return void (c.certificates ??= []).push({ name, domains: [], challenge: "upload", chain: String(item.chain), key: String(item.key) });
        const kind = item.keyType ? { keyType: item.keyType as "ec384" } : {};
        if (!asks) {
          const cert = { name, domains, challenge: item.source === "company" ? "request" : item.source, ...kind } as NonNullable<Config["certificates"]>[number];
          if (item.source === "own-authority") {
            const wished = String(item.by ?? known(c, "own")[0]?.name ?? newOwn);
            cert.authority = wished === newOwn ? free(`${c.system.hostname}-authority`, (c.authorities ?? []).map((a) => a.name)) : wished;
            if (wished === newOwn) (c.authorities ??= []).push({ name: cert.authority, type: "own" });
          }
          return void (c.certificates ??= []).push(cert);
        }
        const cert = { name, domains, challenge: item.challenge, ...kind, ...(item.authority ? { authority: item.authority } : {}) } as NonNullable<Config["certificates"]>[number];
        if (item.challenge !== "dns") cert.zone = String(item.zone);
        else if (!adding) cert.dnsAccount = String(item.dnsAccount);
        else {
          cert.dnsAccount = free(String(account.provider), accounts(c).map((x) => x.value));
          (c.dnsAccounts ??= []).push(accountOut(providers)({ ...account, name: cert.dnsAccount }) as Account);
        }
        (c.certificates ??= []).push(cert);
        if (!item.authority && !c.acme?.acceptTerms) c.acme = { ...c.acme, acceptTerms: true, ...(acme.email ? { email: String(acme.email) } : {}) };
      });
      onDone(name);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const nameInput = input({ key: "name", label: "Name in this firewall", placeholder: wish, help: `Empty means ${wish}` });
  const usual = wanted.filter((f) => !f.more);
  const rare = wanted.filter((f) => f.more);
  const more = (
    <details>
      <summary className="cursor-pointer text-sm font-medium">More settings</summary>
      <div className="mt-4">{input(keyField)}</div>
    </details>
  );
  const steps: ReactNode[] = [
    <div key="source" className="grid gap-x-8 gap-y-5 md:grid-cols-2">
      <Pick
        label="Where does it come from?"
        value={item.source as "request"}
        onChange={(source) => set({ source })}
        options={[
          { value: "request", label: known(config, "acme").length ? "Request one from a public authority" : `Request one from ${authorityOf(config)}`, help: "Browsers trust it everywhere. For names on the internet. Renews itself" },
          { value: "own-authority" as "request", label: "Let this firewall sign it", help: "For names and addresses in your network. You install one file on your devices, and they trust all of them. Renews itself" },
          { value: "upload" as "request", label: "Upload one that you have", help: "From your company or another seller. You renew it yourself, and the firewall reminds you" },
          { value: "company" as "request", label: "Ask the authority of your company", help: "You download a signing request, and upload what they send back" },
          { value: "self-signed" as "request", label: "Self-signed", help: "For tests. Every device warns about it. Renews itself" },
        ]}
      />
      {upload ? (
        <div className="space-y-5">
          <FromFile onRead={({ chain, key }) => set({ chain, key })} />
          {uploadFields.map((f) => input(f))}
          {nameInput}
        </div>
      ) : (
        <div className="space-y-5">
          {input(asks ? domainsField : { ...domainsField, label: "Names or addresses", placeholder: "nas.home.arpa or 192.168.1.5", help: "What people type to get there" })}
          {asks && known(config, "acme").length > 0 && input({ key: "authority", label: "Authority", type: "choice", none: authorityOf(config), options: (c) => known(c, "acme").map((a) => ({ value: a.name })) })}
          {item.source === "own-authority" && known(config, "own").length > 0 && input({ key: "by", label: "Signed by", type: "choice", options: (c) => [...known(c, "own").map((a) => ({ value: a.name })), { value: newOwn, label: "A new authority" }] }, { by: known(config, "own")[0]!.name, ...item })}
          {item.source === "own-authority" && known(config, "own").length === 0 && <p className="text-sm text-soft">The firewall makes its authority now. Under More authorities you then find the file for your devices.</p>}
          {!asks && nameInput}
          {!asks && more}
        </div>
      )}
    </div>,
    <Pick
      label={`How do you prove that ${domains.length === 1 ? `${domains[0]} is` : "these names are"} yours?`}
      value={item.challenge as "dns" | "http" | "tls-alpn" | ""}
      onChange={(challenge) => set({ challenge })}
      options={[
        { value: "dns", label: "With a DNS record", help: "The firewall adds it at your DNS provider, such as Cloudflare or Route 53. Works for every name, also when nothing is reachable from the internet" },
        { value: "http", label: "Through port 80", help: "The authority connects to this firewall. The names must lead to its internet address", why: wild ? "Names with * need a DNS record" : undefined },
        { value: "tls-alpn", label: "Through port 443", help: "The same, for connections where the provider blocks port 80", why: wild ? "Names with * need a DNS record" : undefined },
      ]}
    />,
    <>
      {item.challenge === "dns" ? (
        <>
          {accounts(config).length > 0 && input({ key: "dnsAccount", label: "DNS account", type: "choice", options: () => [...accounts(config), { value: another, label: "Add another account" }] })}
          {adding && (
            <>
              {forAccount({ key: "provider", label: "DNS provider", type: "choice", options: providerOptions(providers), help: "Where the DNS records of the domain are managed. That can be another company than the one that sold it" })}
              {usual.map(forAccount)}
              {rare.length > 0 && (
                <details>
                  <summary className="cursor-pointer text-sm font-medium">More settings</summary>
                  <div className="mt-4 space-y-5">{rare.map(forAccount)}</div>
                </details>
              )}
            </>
          )}
        </>
      ) : (
        input({ key: "zone", label: "Zone of the internet", type: "choice", options: names("zones"), help: "Where the authority comes in. No policy is needed" })
      )}
      {!item.authority && !config.acme?.acceptTerms && [terms(config.acme?.directory), emailField].map((f) => input(f, acme, (key, v) => (setError(""), setAcme((a) => ({ ...a, [key]: v })))))}
      {nameInput}
      {more}
    </>,
  ];
  return (
    <Dialog wide={step === 0} title="Add certificate" onClose={onClose}>
      <form className="space-y-5" onSubmit={(e) => void next(e)}>
        {asks && <p className="text-xs text-soft">Step {step + 1} of 3</p>}
        {error && <Notice tone="bad">{error}</Notice>}
        {steps[step]}
        <div className="sticky bottom-0 z-10 -mx-6 -mb-6 flex justify-end gap-2 border-t border-line bg-raised px-6 py-3">
          {step > 0 && <Button onClick={() => (setError(""), setStep(step - 1))}>Back</Button>}
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={edit.isPending} onMouseDown={(e) => e.preventDefault()}>
            {!asks || step === 2 ? "Save to draft" : "Next"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

const day = (iso: string) => <span title={when(iso)}>{new Date(iso).toLocaleDateString(undefined, { dateStyle: "medium" })}</span>;
const states = { valid: "good", requesting: "plain", waiting: "plain", failed: "bad", expired: "bad" } as const;
const ways: Record<string, string> = { http: "proven through port 80", "tls-alpn": "proven through port 443" };
const requested = is("challenge", "http", "tls-alpn", "dns");

/** Where a certificate comes from, and who renews it. */
function Source({ item: i, config }: { item: Item; config: Config }) {
  const by = config.authorities?.find((a) => a.name === i.authority);
  const [from, more] = {
    upload: ["Uploaded", "you renew it"],
    request: ["Your company", "you renew it"],
    "self-signed": ["Self-signed", "renews itself"],
    "own-authority": [`Authority ${String(i.authority ?? "")}`, "renews itself"],
  }[String(i.challenge)] ?? [by ? by.name : authorityOf(config), `renews itself, ${i.challenge === "dns" ? `proven with DNS account ${String(i.dnsAccount ?? "")}` : ways[String(i.challenge)]}`];
  return (
    <>
      {from}
      <p className="text-xs text-soft">{more}</p>
    </>
  );
}

const made: Record<string, { label: string; to: string; help: string }> = {
  web: { label: "Web interface", to: "/system", help: "Browsers warn about it" },
  "vpn-authority": { label: "Authority for VPN and Wi-Fi accounts", to: "/vpn", help: "Devices have to trust it" },
  vpn: { label: "IPsec VPN", to: "/vpn", help: "Renews itself" },
  radius: { label: "Wi-Fi accounts", to: "/radius", help: "Renews itself" },
  inspection: { label: "SSL inspection", to: "/decryption", help: "Devices have to trust it" },
};

/** What the services use that nobody chose a certificate for. */
function Made() {
  const all = useQuery({ queryKey: ["certificates-made"], queryFn: () => take(client.GET("/certificates/made")), refetchInterval: 15000, enabled: onFirewall, retry: false });
  if (!all.data?.length) return null;
  return (
    <Panel title="Made by the firewall" className="mt-10">
      <p className="px-5 py-4 text-sm text-soft">These services have no certificate from the list above, so the firewall made one. Open the service to choose another.</p>
      <Table head={["For", "Name in it", "Valid until", ""]} empty="">
        {all.data.map((x) => (
          <tr key={x.use}>
            <Cell>
              <Link className="text-link" to={made[x.use]!.to}>
                {made[x.use]!.label}
              </Link>
            </Cell>
            <Cell>{x.name}</Cell>
            <Cell>{day(x.expires)}</Cell>
            <Cell className="text-soft">{made[x.use]!.help}</Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

/** Asks before something that cannot be undone. */
function Revoke({ name, onClose }: { name: string; onClose: () => void }) {
  const revoke = useAction(() => take(client.POST("/certificates/{name}/revoke", { params: { path: { name } } })));
  return (
    <Dialog title={`Revoke ${name}?`} onClose={onClose}>
      <div className="space-y-4 text-sm">
        {revoke.error && <Notice tone="bad">{revoke.error.message}</Notice>}
        <p>Do this when somebody else may have its private key. The authority then tells browsers not to trust it, and the firewall requests a new one with a new key. This cannot be undone.</p>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="danger" disabled={revoke.isPending} onClick={() => revoke.mutate(undefined, { onSuccess: onClose })}>
            Revoke and request again
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

export function Certificates() {
  const draft = useDraft();
  const live = useQuery({ queryKey: ["certificates"], queryFn: () => take(client.GET("/certificates")), refetchInterval: 5000, enabled: onFirewall });
  const { operate } = useRights();
  const renew = useAction((name: string) => take(client.POST("/certificates/{name}/renew", { params: { path: { name } } })));
  const [authority, setAuthority] = useState(false);
  const [revoking, setRevoking] = useState("");
  const acme = draft.data?.config.acme;
  const problems = draft.data?.problems.filter((p) => p.path[0] === "acme") ?? [];
  const of = (i: Item) => live.data?.find((x) => x.name === i.name);
  return (
    <>
      {renew.error && <Notice tone="bad">{renew.error.message}</Notice>}
      <CollectionPage
        name="certificates"
        noun="certificate"
        title="Certificates"
        about="All certificates in one place. Each service chooses the one it needs: websites, this web interface, VPN, Wi-Fi accounts, guest access and the time server."
        empty="No certificates yet. Add one, commit, and the firewall gets it within a minute or two."
        fresh={() => ({ name: "", domains: [], challenge: "http" })}
        adder={(x) => <AddCertificate {...x} />}
        columns={[
          nameColumn,
          { head: "Names", cell: (i) => <Words of={i.challenge === "upload" ? of(i)?.domains : i.domains} any="in the file" /> },
          {
            head: "State",
            live: true,
            cell: (i) => {
              const s = of(i);
              if (i.challenge === "request" && !i.chain)
                return (
                  <a className="text-link" href={`${base}/certificates/${encodeURIComponent(String(i.name))}/request`} download>
                    Download the signing request
                    <span className="block text-xs text-soft">Then edit this and add the answer</span>
                  </a>
                );
              if (!s) return <span className="text-soft">after the commit</span>;
              return (
                <>
                  <Tag tone={states[s.state]}>{s.state}</Tag>
                  {s.error && <p className="mt-1 max-w-md text-xs break-words text-bad">{s.error}</p>}
                  {s.error && s.next && <p className="mt-1 text-xs text-soft">Next try {when(s.next)}</p>}
                </>
              );
            },
          },
          {
            head: "Valid until",
            live: true,
            cell: (i) => {
              const s = of(i);
              if (!s?.expires || s.selfSigned) return <span className="text-soft">—</span>;
              return (
                <>
                  {day(s.expires)}
                  <p className="text-xs text-soft">{s.issuer}</p>
                </>
              );
            },
          },
          { head: "Comes from", cell: (i, c) => <Source item={i} config={c} /> },
          { head: "Used in", cell: (i) => <UsedIn collection="certificates" name={String(i.name)} say={say} /> },
          {
            head: "Renew",
            live: true,
            cell: (i) =>
              operate && of(i) && !of(i)?.uploaded ? (
                <>
                  <IconButton label={`Renew ${i.name} now`} disabled={renew.isPending} onClick={() => renew.mutate(String(i.name))}>
                    <RefreshCw size={16} />
                  </IconButton>
                  {requested(i) && !of(i)?.selfSigned && (
                    <IconButton label={`Revoke ${i.name}`} onClick={() => setRevoking(String(i.name))}>
                      <ShieldOff size={16} />
                    </IconButton>
                  )}
                </>
              ) : null,
          },
        ]}
        fields={[
          nameField,
          descriptionField,
          {
            key: "challenge",
            label: "Where it comes from",
            type: "choice",
            options: () => [
              { value: "dns", label: "Requested, proven with a DNS record" },
              { value: "http", label: "Requested, proven through port 80" },
              { value: "tls-alpn", label: "Requested, proven through port 443" },
              { value: "own-authority", label: "Signed by this firewall" },
              { value: "upload", label: "Uploaded" },
              { value: "request", label: "The authority of your company" },
              { value: "self-signed", label: "Self-signed" },
            ],
            help: "Names with * need a DNS record when they are requested",
          },
          { ...domainsField, show: (i) => i.challenge !== "upload" },
          { key: "authority", label: "Authority", type: "choice", none: draft.data ? `${authorityOf(draft.data.config)}, the standard one` : "The standard one", options: making((c: Config) => known(c, "acme").map((a) => ({ value: a.name })), { kind: "authorities", with: { type: "acme" } }), show: requested },
          { key: "authority", label: "Signed by", type: "choice", options: making((c: Config) => known(c, "own").map((a) => ({ value: a.name })), { kind: "authorities", with: { type: "own" } }), show: is("challenge", "own-authority") },
          { key: "zone", label: "Zone of the internet", type: "choice", options: names("zones"), show: is("challenge", "http", "tls-alpn"), help: "The names must lead to the address of the firewall there" },
          { key: "dnsAccount", label: "DNS account", type: "choice", options: making(accounts, "dnsAccounts"), show: is("challenge", "dns") },
          ...uploadFields.map((f) => ({ ...f, show: is("challenge", "upload") })),
          { ...uploadFields[0]!, label: "Answer of your company", help: "The certificate that they made from the signing request, with those of its issuers", show: is("challenge", "request") },
          { ...keyField, show: (i) => i.challenge !== "upload" },
          { key: "profile", label: "Profile", more: true, placeholder: "the usual one", help: "Some authorities offer several, such as shortlived at Let's Encrypt", show: requested },
          { key: "preferredChain", label: "Name of the root certificate", more: true, placeholder: "the usual one", help: "If the authority offers several", show: requested },
        ]}
        convert={{ in: (i) => i, out: (i) => ({ domains: [], ...i }) }}
      />
      <Made />
      {draft.data && (
        <Panel title="Standard authority" className="mt-10">
          <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4">
            <div className="min-w-0 text-sm">
              <p className="font-medium">{authorityOf(draft.data.config)}</p>
              <p className="mt-1 text-soft">{acme?.acceptTerms ? `You accepted its terms${acme.email ? `. It may write to ${acme.email}` : ""}` : "Ready to use. You accept its terms with your first certificate"}</p>
              {problems.map((p) => (
                <p key={p.message} className="mt-1 text-xs text-bad">
                  {p.message}
                </p>
              ))}
            </div>
            {operate && (
              <Button onClick={() => setAuthority(true)}>
                <Pencil size={16} aria-hidden /> Change
              </Button>
            )}
          </div>
        </Panel>
      )}
      {revoking && <Revoke name={revoking} onClose={() => setRevoking("")} />}
      {authority && draft.data && <Authority config={draft.data.config} onClose={() => setAuthority(false)} />}
      <Authorities />
      <Accounts />
    </>
  );
}
