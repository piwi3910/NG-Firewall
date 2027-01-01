import { useQuery } from "@tanstack/react-query";
import { Pencil, RefreshCw } from "lucide-react";
import { type FormEvent, type ReactNode, useRef, useState } from "react";
import { client, type Config, take, useAction, useDraft, useEdit, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import { Editor, type Field, Input, type Item } from "../form";
import { making } from "../making";
import type { components } from "../schema";
import { live as onFirewall } from "../scope";
import { Button, Dialog, IconButton, Notice, Panel, Pick, Tag, when } from "../ui";
import { names } from "./collections";
import { descriptionField, is, nameColumn, nameField } from "./publish";

type Provider = components["schemas"]["DnsProvider"];
type Account = NonNullable<Config["dnsAccounts"]>[number];

// ---- the authority ----

/** Authorities with ACME. The others give a key ID and a key to people with an account there. */
const authorities = [
  { value: "", label: "Let's Encrypt" },
  { value: "https://acme-staging-v02.api.letsencrypt.org/directory", label: "Let's Encrypt, for trying out (browsers do not trust it)" },
  { value: "https://acme.zerossl.com/v2/DV90", label: "ZeroSSL", keys: true },
  { value: "https://dv.acme-v02.api.pki.goog/directory", label: "Google Trust Services", keys: true },
  { value: "https://acme.ssl.com/sslcom-dv-ecc", label: "SSL.com", keys: true },
  { value: "https://acme-api.actalis.com/acme/directory", label: "Actalis", keys: true },
];
const own = "own";
const authorityOf = (c: Config) => authorities.find((a) => a.value === (c.acme?.directory ?? ""))?.label.split(",")[0] ?? new URL(c.acme!.directory!).host;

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
  const known = authorities.some((a) => a.value === (now.directory ?? ""));
  const keys = (i: Item) => i.authority === own || Boolean(authorities.find((a) => a.value === (i.authority ?? ""))?.keys);
  return (
    <Editor
      title="Certificate authority"
      fields={[
        { key: "authority", label: "Authority", type: "choice", none: "Let's Encrypt", options: () => [...authorities.slice(1), { value: own, label: "Another one, or your own" }], help: "After a change, all certificates are requested from there" },
        { key: "directory", label: "Its ACME address", placeholder: "https://ca.example.com/acme/directory", show: is("authority", own) },
        { key: "externalKeyId", label: "Key ID", help: "You find it in your account at the authority, often under ACME or EAB", show: keys },
        { key: "externalKey", label: "Key", type: "password", help: "The HMAC key that goes with it", show: keys },
        emailField,
        { ...terms("x"), help: "For Let's Encrypt: letsencrypt.org/repository. Others have theirs on their website" },
      ]}
      initial={{ ...now, authority: known ? now.directory : own }}
      config={config}
      path={["acme"]}
      onClose={onClose}
      onSave={async ({ authority, directory, ...rest }) => {
        const to = authority === own ? directory : authority;
        await edit.mutateAsync((c) => void (c.acme = { ...rest, ...(to ? { directory: String(to) } : {}) }));
      }}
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

/** Adds a certificate in steps: where it comes from, how to prove the names, and with what. */
function AddCertificate({ config, onClose, onDone }: { config: Config; onClose: () => void; onDone: (name: string) => void }) {
  const edit = useEdit();
  const providers = useProviders();
  const [step, setStep] = useState(0);
  const [error, setError] = useState("");
  const [shown, setShown] = useState<Item>({ source: "request", domains: [], challenge: "", zone: internet(config), dnsAccount: accounts(config)[0]?.value ?? another });
  // What the inputs hold now, also before the next render.
  const latest = useRef(shown);
  const [account, setAccount] = useState<Item>({ provider: "" });
  const [acme, setAcme] = useState<Item>({});
  const view = (item: Item) => {
    const domains = (item.domains as string[]) ?? [];
    return { item, domains, wild: domains.some((d) => d.startsWith("*.")), upload: item.source === "upload", adding: item.challenge === "dns" && item.dnsAccount === another };
  };
  const { item, domains, wild, upload, adding } = view(shown);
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

  const missing = ({ item, domains, upload, adding }: ReturnType<typeof view>) => {
    if (step === 0) {
      if (upload) return !item.chain ? "Choose or paste the certificate" : !item.key ? "Choose or paste the private key" : "";
      return domains.length ? "" : "Enter at least one name";
    }
    if (step === 1) return item.challenge ? "" : "Choose a way";
    if (item.challenge !== "dns" && !item.zone) return "Choose the zone of the internet";
    if (adding && !provider) return "Choose your DNS provider";
    if (adding) {
      const empty = wanted.find((f) => (f.key === "token" || f.key === "server" || f.key === "keyName" || provider?.settings.some((s) => s.required && mark + s.name === f.key)) && !account[f.key]);
      if (empty) return `Enter: ${empty.label}`;
    }
    return config.acme?.acceptTerms || acme.acceptTerms ? "" : "Accept the terms of the authority";
  };
  const next = async (e: FormEvent) => {
    e.preventDefault();
    e.stopPropagation(); // it can be on top of another form
    // A list takes the typed value when it loses the focus.
    (document.activeElement as HTMLElement | null)?.blur();
    const now = view(latest.current);
    const { item, domains, wild, upload, adding } = now;
    const why = missing(now);
    if (why) return setError(why);
    const name = String(item.name || wishFor(now));
    if (taken.includes(name)) return setError(`${name} already exists`);
    if (!upload && step < 2) {
      if (step === 0) set({ challenge: wild ? "dns" : item.challenge });
      return setStep(step + 1);
    }
    try {
      await edit.mutateAsync((c) => {
        if (upload) return void (c.certificates ??= []).push({ name, domains: [], challenge: "upload", chain: String(item.chain), key: String(item.key) });
        const cert = { name, domains, challenge: item.challenge } as NonNullable<Config["certificates"]>[number];
        if (item.challenge !== "dns") cert.zone = String(item.zone);
        else if (!adding) cert.dnsAccount = String(item.dnsAccount);
        else {
          cert.dnsAccount = free(String(account.provider), accounts(c).map((x) => x.value));
          (c.dnsAccounts ??= []).push(accountOut(providers)({ ...account, name: cert.dnsAccount }) as Account);
        }
        (c.certificates ??= []).push(cert);
        if (!c.acme?.acceptTerms) c.acme = { ...c.acme, acceptTerms: true, ...(acme.email ? { email: String(acme.email) } : {}) };
      });
      onDone(name);
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const nameInput = input({ key: "name", label: "Name in this firewall", placeholder: wish, help: `Empty means ${wish}` });
  const usual = wanted.filter((f) => !f.more);
  const rare = wanted.filter((f) => f.more);
  const steps: ReactNode[] = [
    <>
      <Pick
        label="Where does it come from?"
        value={item.source as "request"}
        onChange={(source) => set({ source })}
        options={[
          { value: "request", label: `Request one from ${authorityOf(config)}`, help: "The firewall requests it and renews it by itself" },
          { value: "upload" as "request", label: "Upload one that you have", help: "From your company or another seller. You renew it yourself, and the firewall reminds you" },
        ]}
      />
      {upload ? (
        <>
          {uploadFields.map((f) => input(f))}
          {nameInput}
        </>
      ) : (
        input(domainsField)
      )}
    </>,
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
      {!config.acme?.acceptTerms && [terms(config.acme?.directory), emailField].map((f) => input(f, acme, (key, v) => (setError(""), setAcme((a) => ({ ...a, [key]: v })))))}
      {nameInput}
    </>,
  ];
  return (
    <Dialog title="Add certificate" onClose={onClose}>
      <form className="space-y-5" onSubmit={(e) => void next(e)}>
        {!upload && <p className="text-xs text-soft">Step {step + 1} of 3</p>}
        {error && <Notice tone="bad">{error}</Notice>}
        {steps[step]}
        <div className="sticky bottom-0 z-10 -mx-6 -mb-6 flex justify-end gap-2 border-t border-line bg-raised px-6 py-3">
          {step > 0 && <Button onClick={() => (setError(""), setStep(step - 1))}>Back</Button>}
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={edit.isPending} onMouseDown={(e) => e.preventDefault()}>
            {upload || step === 2 ? "Save to draft" : "Next"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

const states = { valid: "good", requesting: "plain", waiting: "plain", failed: "bad", expired: "bad" } as const;
const ways: Record<string, string> = { http: "Port 80", "tls-alpn": "Port 443", upload: "Uploaded by you" };
const requested = is("challenge", "http", "tls-alpn", "dns");

export function Certificates() {
  const draft = useDraft();
  const live = useQuery({ queryKey: ["certificates"], queryFn: () => take(client.GET("/certificates")), refetchInterval: 5000, enabled: onFirewall });
  const { operate } = useRights();
  const renew = useAction((name: string) => take(client.POST("/certificates/{name}/renew", { params: { path: { name } } })));
  const [authority, setAuthority] = useState(false);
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
        about="Let browsers trust the websites that policies send to your servers, and this web interface."
        empty="No certificates yet. Add one, commit, and the firewall gets it within a minute or two."
        fresh={() => ({ name: "", domains: [], challenge: "http" })}
        adder={(x) => <AddCertificate {...x} />}
        columns={[
          nameColumn,
          { head: "Domains", cell: (i) => <Words of={i.challenge === "upload" ? of(i)?.domains : i.domains} any="in the file" /> },
          {
            head: "State",
            live: true,
            cell: (i) => {
              const s = of(i);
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
                  {when(s.expires)}
                  <p className="text-xs text-soft">{s.issuer}</p>
                </>
              );
            },
          },
          { head: "Proof", cell: (i) => (i.challenge === "dns" ? `DNS, ${String(i.dnsAccount ?? "")}` : (ways[String(i.challenge)] ?? "")) },
          {
            head: "Renew",
            live: true,
            cell: (i) =>
              operate && of(i) && !of(i)?.uploaded ? (
                <IconButton label={`Request ${i.name} again now`} disabled={renew.isPending} onClick={() => renew.mutate(String(i.name))}>
                  <RefreshCw size={16} />
                </IconButton>
              ) : null,
          },
        ]}
        fields={[
          nameField,
          descriptionField,
          {
            key: "challenge",
            label: "Prove that the names are yours",
            type: "choice",
            options: () => [
              { value: "dns", label: "With a DNS record" },
              { value: "http", label: "Through port 80 of this firewall" },
              { value: "tls-alpn", label: "Through port 443 of this firewall" },
              { value: "upload", label: "Not needed, I upload a certificate" },
            ],
            help: "Names with * need a DNS record",
          },
          { ...domainsField, show: requested },
          { key: "zone", label: "Zone of the internet", type: "choice", options: names("zones"), show: is("challenge", "http", "tls-alpn"), help: "The names must lead to the address of the firewall there" },
          { key: "dnsAccount", label: "DNS account", type: "choice", options: making(accounts, "dnsAccounts"), show: is("challenge", "dns") },
          ...uploadFields.map((f) => ({ ...f, show: is("challenge", "upload") })),
        ]}
        convert={{ in: (i) => i, out: (i) => ({ domains: [], ...i }) }}
      />
      {draft.data && (
        <Panel title="Certificate authority" className="mt-10">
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
      {authority && draft.data && <Authority config={draft.data.config} onClose={() => setAuthority(false)} />}
      <Accounts />
    </>
  );
}
