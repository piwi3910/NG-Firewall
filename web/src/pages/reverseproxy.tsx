import { useQuery } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { useContext, useState } from "react";
import { Link } from "react-router";
import { client, type Config, drop, samePath, take, useDraft, useEdit, useRename, useRights } from "../api";
import { useGlobal } from "../central";
import { CollectionPage, Removal, Words } from "../collection";
import { Making } from "../making";
import type { Item } from "../form";
import { certificates } from "../objects";
import { openAt, place, PolicyDialog, pools, sentTo } from "../policy";
import { live as onFirewall } from "../scope";
import { Button, bytes, Cell, Choice, IconButton, Notice, Panel, Table, Tag } from "../ui";
import { descriptionField, nameColumn, nameField } from "./collections";
import { clusters } from "./kubernetesclusters";
import { reads } from "./webfirewall";

type Policy = Config["policies"][number];
/** One policy that sends visitors to a pool. set is the rule set it is in, if any. */
type Site = { p: Policy; set?: string };

const isSite = (c: Config) => (p: Policy) => !!p.sendTo?.reverseProxy || (!!p.sendTo?.pool && ["https", "http"].includes(modeOf(c, p)));
const sitesOf = (c: Config): Site[] => [
  ...c.policies.filter(isSite(c)).map((p) => ({ p })),
  ...(c.ruleSets ?? []).flatMap((s) => s.policies.filter(isSite(c)).map((p) => ({ p, set: s.name }))),
];
const find = (c: Config, { p, set }: Site) => (set ? c.ruleSets?.find((s) => s.name === set)?.policies : c.policies)?.find((x) => x.name === p.name);

/** The names under which a site runs. A rule set runs once for each policy that applies it, and each address counts apart. */
const runs = (c: Config, { p, set }: Site) => {
  const names = set ? c.policies.filter((a) => a.ruleSet === set).map((a) => `${a.name}.${p.name}`) : [p.name];
  return (x: { name: string }) => names.includes(x.name.split("/")[0]!);
};

const modes: Record<string, string> = { https: "HTTPS", http: "HTTP, not encrypted" };
const modeOf = (c: Config, p: Policy) => {
  const to = sentTo(c, p);
  return to?.mode || (to?.certificate ? "https" : "tcp");
};

/** What a new website starts with. Who may come in and which servers answer is for the person to say. */
const fresh: Item = { name: "", from: "", to: "", action: "allow", services: ["https"], sendTo: { mode: "https", redirectHttp: true }, webFirewall: { mode: "detect" } };

/** What a policy names instead of saying how the firewall answers for a website. */
const Shared = () => (
  <CollectionPage
    name="reverseProxies"
    noun="reverse proxy"
    title="Reverse proxy"
    empty="No reverse proxies yet."
    fresh={() => ({ name: "", mode: "https", redirectHttp: true })}
    columns={[
      nameColumn,
      { head: "Names", cell: (i) => <Words of={(i.hostNames as string[] | undefined) ?? []} any="any name" /> },
      { head: "Servers", cell: (i) => (i.pool ? <Link to={openAt("/server-pools", "serverPools", i.pool)}>{String(i.pool)}</Link> : i.cluster ? <Link to={openAt("/kubernetes-clusters", "kubernetesClusters", i.cluster)}>{`Ingresses of ${String(i.cluster)}`}</Link> : "—") },
      { head: "Certificate", cell: (i) => (i.certificate ? <Link to={openAt("/certificates", "certificates", i.certificate)}>{String(i.certificate)}</Link> : "none") },
      { head: "Used by", cell: (i, c) => <Words of={sitesOf(c).filter((s) => s.p.sendTo?.reverseProxy === i.name).map((s) => (s.set ? `${s.set}: ${s.p.name}` : s.p.name))} any="no policy" /> },
    ]}
    fields={[
      nameField,
      descriptionField,
      { key: "pool", label: "Servers (load balancer)", type: "choice", options: pools, show: (i) => !i.cluster },
      { key: "cluster", label: "Kubernetes Ingress source", type: "choice", none: "None", options: clusters, show: (i) => onFirewall && !i.pool, help: { text: "Instead of a load balancer. Ingresses and HTTPRoutes of the class kuvryn-guard add their host names and paths without a commit, but only names that match the list here, such as *.apps.example.com. Names that something else on the firewall answers to are refused", doc: "kubernetes#ingresses-as-websites" } },
      { key: "clusterCertificates", label: "Use TLS secrets of the cluster", type: "check", show: (i) => !!i.cluster && i.mode !== "http", help: { text: "Shows the TLS secret that an Ingress or Gateway names, such as one of cert-manager. The operator needs the right to read secrets for it. Other names get the certificate below", doc: "kubernetes#ingresses-as-websites" } },
      {
        key: "mode",
        label: "Visitors use",
        type: "choice",
        options: () => [
          { value: "https", label: "HTTPS" },
          { value: "http", label: "HTTP, without encryption" },
        ],
      },
      { key: "certificate", label: "Certificate", type: "choice", none: "None", options: certificates, show: (i) => i.mode !== "http" },
      { key: "hostNames", label: "Host names, or any", type: "list", placeholder: "www.example.com" },
      { key: "path", label: "Only below this path", placeholder: "Every path" },
      { key: "redirectHttp", label: "Send visitors of port 80 to HTTPS", type: "check", show: (i) => i.mode !== "http" },
    ]}
  />
);

/** The websites that visitors can reach through the firewall. Below the reverse proxies, it shows and changes policies, and keeps nothing of its own. */
export function ReverseProxy() {
  const draft = useDraft();
  const edit = useEdit();
  const rename = useRename();
  const { operate } = useRights();
  const global = useGlobal();
  const making = useContext(Making);
  const published = useQuery({ queryKey: ["published"], queryFn: () => take(client.GET("/status/published")), refetchInterval: 5000, enabled: onFirewall, retry: false });
  const certificates = useQuery({ queryKey: ["certificates"], queryFn: () => take(client.GET("/certificates")), refetchInterval: 5000, enabled: onFirewall });
  const inspected = useQuery({ queryKey: ["web-firewall"], queryFn: () => take(client.GET("/status/web-firewall")), refetchInterval: 5000, enabled: onFirewall });
  const [open, setOpen] = useState<{ item: Item; isNew: boolean } | null>(null);
  const [leaving, setLeaving] = useState("");
  if (making) return <Shared />;
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config, problems, changes } = draft.data;
  const sites = sitesOf(config);
  const save = async (item: Item, old?: string) => {
    if (!item.from) throw new Error("Choose the zone of the visitors");
    await edit.mutateAsync((c) => place(c, item, old));
    if (old !== undefined && item.name !== old) await rename.mutateAsync({ collection: "policies", from: old, to: String(item.name) });
  };

  const row = (site: Site) => {
    const { p, set } = site;
    const to = sentTo(config, p)!;
    const cluster = config.reverseProxies?.find((r) => r.name === to.reverseProxy)?.cluster;
    const mode = modeOf(config, p);
    const mine = runs(config, site);
    const now = (published.data ?? []).filter(mine);
    // Policies that differ only in their zone run as one, under the name of the first.
    const servers = now[0]?.servers ?? published.data?.find((x) => sites.some((s) => sentTo(config, s.p)?.pool === to.pool && runs(config, s)(x)))?.servers ?? [];
    const up = servers.filter((s) => s.state === "up" || s.state === "unchecked").length;
    const waf = (inspected.data?.services ?? []).filter(mine);
    const suspicious = waf.reduce((n, x) => n + x.suspicious, 0);
    const cert = to.certificate ? certificates.data?.find((x) => x.name === to.certificate) : undefined;
    const path = set ? ["ruleSets", set] : ["policies", p.name];
    const central = global.paths.some((g) => samePath(path, g));
    const own = problems.filter((x) => samePath(x.path, set ? [...path, "policies", p.name] : path));
    const names = to.hostNames ?? [];
    return (
      <tr key={`${set ?? ""}/${p.name}`} className={p.disabled ? "opacity-55" : ""}>
        <Cell>
          <ul>
            {(names.length ? names : ["Any name"]).map((n) => (
              <li key={n} className="font-medium">
                {names.length && !n.includes("*") ? (
                  <a href={`${mode}://${n}${to.path ?? ""}`} target="_blank" rel="noopener noreferrer">{n}{to.path}</a>
                ) : (
                  <>{n}{to.path}</>
                )}
              </li>
            ))}
          </ul>
          <p className="text-xs text-soft">
            {set ? `${set}: ` : ""}{p.name}, {modes[mode]}{to.reverseProxy ? `, reverse proxy ${to.reverseProxy}` : ""}
          </p>
          {(p.disabled || p.signIn?.enabled || central || (!set && changes.some((c) => samePath(c.path, path)))) && (
            <div className="mt-1 flex flex-wrap gap-1.5">
              {p.disabled && <Tag>off</Tag>}
              {p.signIn?.enabled && <Tag tone="good">sign-in first</Tag>}
              {central && <Tag>from the central server</Tag>}
              {!set && changes.some((c) => samePath(c.path, path)) && <Tag tone="warn">edited</Tag>}
            </div>
          )}
          {own.map((x) => (
            <p key={x.message} className="mt-1 max-w-sm text-xs text-bad">{x.message}</p>
          ))}
        </Cell>
        <Cell>{p.from || (set ? "where the set is applied" : "—")}</Cell>
        <Cell>
          {to.pool ? <Link to={openAt("/server-pools", "serverPools", to.pool)}>{to.pool}</Link> : cluster ? <Link to={openAt("/kubernetes-clusters", "kubernetesClusters", cluster)}>Ingresses of {cluster}</Link> : "—"}
          {servers.length > 0 && (
            <p className="mt-1">
              <Tag tone={up === servers.length ? "good" : up ? "warn" : "bad"}>{up} of {servers.length} working</Tag>
            </p>
          )}
        </Cell>
        <Cell>
          {to.certificate ? (
            <>
              <Link to={openAt("/certificates", "certificates", to.certificate)}>{to.certificate}</Link>
              {cert && (
                <p className="mt-1">
                  <Tag tone={cert.state === "valid" ? "good" : cert.state === "failed" || cert.state === "expired" ? "bad" : "warn"}>{cert.state}</Tag>
                </p>
              )}
            </>
          ) : (
            <span className="text-soft">none</span>
          )}
        </Cell>
        <Cell>
          {reads(config, p) ? (
            <>
              <Choice
                label={`Web firewall for ${p.name}`}
                value={p.webFirewall?.mode ?? "off"}
                options={[
                  { value: "off", label: "Off" },
                  { value: "detect", label: "Detect" },
                  { value: "block", label: "Block" },
                ]}
                disabled={!operate || central || edit.isPending}
                onChange={(v) =>
                  edit.mutate((c) => {
                    const found = find(c, site);
                    if (!found) return;
                    if (v === "off") delete found.webFirewall;
                    else found.webFirewall = { ...found.webFirewall, mode: v };
                  })
                }
              />
              {waf.length > 0 && (
                <p className="mt-1 text-xs text-soft">
                  <Link to="/web-firewall">{suspicious.toLocaleString()} suspicious</Link>, {waf.reduce((n, x) => n + x.blocked, 0).toLocaleString()} stopped
                </p>
              )}
            </>
          ) : (
            <span className="text-soft">only for allowed traffic</span>
          )}
        </Cell>
        {onFirewall && (
          <Cell className="whitespace-nowrap tabular-nums">
            {now.length ? (
              <>
                {now.reduce((n, x) => n + x.totalConnections, 0).toLocaleString()}
                <p className="text-xs text-soft">{bytes(now.reduce((n, x) => n + x.bytesOut, 0))} sent</p>
              </>
            ) : (
              <span className="text-soft">—</span>
            )}
          </Cell>
        )}
        <Cell className="w-0 py-1">
          {set ? (
            <Link className="text-sm whitespace-nowrap" to={openAt("/rule-sets", "ruleSets", set)}>Open rule set</Link>
          ) : operate && !central ? (
            <div className="flex justify-end">
              <IconButton label={`Edit ${p.name}`} onClick={() => setOpen({ item: p as unknown as Item, isNew: false })}>
                <Pencil size={16} />
              </IconButton>
              <IconButton label={`Delete ${p.name}`} disabled={edit.isPending} onClick={() => setLeaving(p.name)}>
                <Trash2 size={16} />
              </IconButton>
            </div>
          ) : null}
        </Cell>
      </tr>
    );
  };

  const error = edit.error ?? rename.error ?? published.error ?? inspected.error;
  return (
    <>
      <Shared />
      {error && (
        <div className="mt-4">
          <Notice tone="bad">{error.message}</Notice>
        </div>
      )}
      <Panel
        title="Websites"
        className="mt-4"
        actions={
          operate && (
            <Button onClick={() => setOpen({ item: fresh, isNew: true })}>
              <Plus size={16} /> Add website
            </Button>
          )
        }
      >
        {sites.length ? (
          <Table head={["Website", "Open to", "Servers", "Certificate", "Web firewall", ...(onFirewall ? ["Requests"] : []), ""]} empty="">
            {sites.map(row)}
          </Table>
        ) : (
          <div className="mx-auto max-w-2xl px-4 py-8 text-sm">
            <p className="font-medium">Nothing is published yet.</p>
            <ol className="mt-2 list-decimal space-y-1 pl-5 text-soft">
              <li>Click <b>Add website</b> and choose the zone of the visitors, usually the internet.</li>
              <li>Choose the servers and the certificate, or add new ones from the same menus, and enter the host name.</li>
              <li>The web firewall starts with Detect, which only writes attacks to the log. Change it to Block when normal requests pass.</li>
            </ol>
          </div>
        )}
      </Panel>
      {leaving && <Removal collection="policies" name={leaving} noun="website" onClose={() => setLeaving("")} onRemove={() => edit.mutateAsync((c) => drop(c.policies, (p) => p.name === leaving))} />}
      {open && (
        <PolicyDialog
          title={open.isNew ? "Add website" : `Edit website ${String(open.item.name)}`}
          initial={open.item}
          website
          isNew={open.isNew}
          config={config}
          problems={problems}
          path={open.isNew ? [] : ["policies", String(open.item.name)]}
          taken={config.policies.map((p) => p.name).filter((n) => open.isNew || n !== open.item.name)}
          onClose={() => setOpen(null)}
          onSave={(item) => save(item, open.isNew ? undefined : String(open.item.name))}
          back={(name) => openAt("/policies", "policies", name)}
        />
      )}
    </>
  );
}
