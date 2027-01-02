import { useQuery } from "@tanstack/react-query";
import { useContext, useState } from "react";
import { Link } from "react-router";
import { client, take, useAction, useDraft, useRights } from "../api";
import { CollectionPage, type Column } from "../collection";
import { Input, type Item } from "../form";
import { Making, making } from "../making";
import { openAt } from "../policy";
import type { components } from "../schema";
import { live, scope } from "../scope";
import { Button, Cell, CopyButton, Dialog, Notice, Panel, Table, Tag, when } from "../ui";
import { descriptionField, nameColumn, nameField, names } from "./collections";

type Status = components["schemas"]["KubernetesStatus"];

/** What the operators in the clusters told last. The first one is this firewall itself. */
export const useClusters = () => useQuery({ queryKey: ["kubernetes"], queryFn: () => take(client.GET("/status/kubernetes")), refetchInterval: 5000, enabled: live, retry: false });

export const clusters = making((c) => (c.kubernetesClusters ?? []).map((k) => ({ value: k.name })), "kubernetesClusters");

const guide = "https://github.com/azrtydxb/Kuvryn-Guard/blob/main/docs/kubernetes.md";

/** The file of a release that installs the operator. Builds between releases have none. */
const install = (version = "") => {
  const releases = "https://github.com/azrtydxb/Kuvryn-Guard/releases";
  return `${releases}/${/^\d+\.\d+\.\d+$/.test(version) ? `download/${version}` : "latest/download"}/kvguard-operator.yaml`;
};

/** What installs the operator with kubectl, so that it finds this firewall and may fill the cluster. */
function command(url: string, cluster: string, token: string, version?: string, web?: { host?: string; chain?: string }) {
  const values: Record<string, string> = { url, cluster, token, ...(web?.chain ? { ...(web.host ? { "server-name": web.host } : {}), "ca.crt": web.chain } : {}) };
  const line = ([k, v]: [string, string]) => (v.includes("\n") ? `  ${k}: |\n${v.trim().replace(/^/gm, "    ")}` : `  ${k}: ${JSON.stringify(v)}`);
  return `kubectl apply -f - <<'EOF'
apiVersion: v1
kind: Namespace
metadata:
  name: kvguard-operator
---
apiVersion: v1
kind: Secret
metadata:
  name: firewall
  namespace: kvguard-operator
stringData:
${Object.entries(values).map(line).join("\n")}
EOF
kubectl apply -f ${install(version)}`;
}

function Connect({ cluster, user, onClose }: { cluster: string; user: string; onClose: () => void }) {
  const draft = useDraft();
  const made = useQuery({ queryKey: ["certificates-made"], queryFn: () => take(client.GET("/certificates/made")), retry: false });
  const log = useQuery({ queryKey: ["changelog", "all"], queryFn: () => take(client.GET("/changelog")), retry: false });
  const [item, setItem] = useState<Item>({ url: window.location.origin });
  const token = useAction(() => take(client.POST("/users/{name}/tokens", { params: { path: { name: user } }, body: { name: `${cluster}-${Date.now().toString(36)}`, role: "updater" } })));
  const text = token.data && command(String(item.url), cluster, token.data.token, log.data?.version, made.data?.find((x) => x.use === "web"));
  return (
    <Dialog title={`Connect ${cluster}`} onClose={onClose}>
      <form
        className="space-y-5 text-sm"
        onSubmit={(e) => {
          e.preventDefault();
          token.mutate(undefined);
        }}
      >
        {token.error && <Notice tone="bad">{token.error.message}</Notice>}
        {text ? (
          <>
            <p>Run this where kubectl reaches the cluster. It installs or updates the operator. The token in it is not shown again.</p>
            <pre data-private className="max-h-64 overflow-auto rounded-md border border-line p-3 font-mono text-xs">{text}</pre>
            <p>
              The operator connects within two minutes. With <a href={guide} target="_blank" rel="noopener noreferrer">an image of your own</a>, leave out the last line.
            </p>
            <div className="flex justify-end gap-2 border-t border-line pt-5">
              <CopyButton text={text} />
              <Button look="main" onClick={onClose}>Close</Button>
            </div>
          </>
        ) : (
          <>
            {draft.data && <Input field={{ key: "url", label: "Firewall URL", help: `As the cluster reaches it. Its zone needs access to the web interface. The operator signs in as ${user}` }} item={item} config={draft.data.config} onChange={(v) => setItem({ url: v })} />}
            <div className="flex justify-end gap-2 border-t border-line pt-5">
              <Button onClick={onClose}>Cancel</Button>
              <Button look="main" type="submit" disabled={!item.url || made.isPending || log.isPending || token.isPending}>Make token</Button>
            </div>
          </>
        )}
      </form>
    </Dialog>
  );
}

const ready = (s: Status["services"][number]) => Math.max(0, ...s.ports.map((p) => p.ready));

function Services({ of, follows }: { of: Status[]; follows: (cluster: string, s: Status["services"][number]) => string[] }) {
  const rows = of.flatMap((k) => k.services.map((s) => ({ k, s })));
  if (!rows.length) return null;
  return (
    <Panel title="Services" className="mt-6">
      <Table head={["Service", "Cluster", "Ports", "Ready endpoints", "Load balancer"]} empty="">
        {rows.map(({ k, s }) => (
          <tr key={`${k.name}/${s.namespace}/${s.name}`}>
            <Cell className="font-medium">{s.namespace}/{s.name}</Cell>
            <Cell>{k.name}</Cell>
            <Cell className="font-mono text-xs">{s.ports.map((p) => (p.name ? `${p.name} ${p.port}` : p.port)).join(", ")}</Cell>
            <Cell>
              <Tag tone={ready(s) ? "good" : "warn"}>{ready(s)}</Tag>
            </Cell>
            <Cell>
              <span className="flex flex-wrap gap-x-3">
                {follows(k.name, s).map((p) => (
                  <Link key={p} to={openAt("/server-pools", "serverPools", p)}>{p}</Link>
                ))}
              </span>
            </Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

function Routes({ of }: { of: Status[] }) {
  const rows = of.flatMap((k) => k.routes.map((r) => ({ k, r })));
  if (!rows.length) return null;
  return (
    <Panel title="Ingresses and HTTPRoutes" className="mt-6">
      <Table head={["Host and path", "Resource", "Service", "Reverse proxy", "Status"]} empty="">
        {rows.map(({ k, r }) => (
          <tr key={`${k.name}/${r.kind}/${r.namespace}/${r.name}/${r.host}${r.path}`}>
            <Cell className="font-medium">{r.host || "Any host"}{r.path === "/" ? "" : r.path}</Cell>
            <Cell>
              {r.kind} {r.namespace}/{r.name}
              <p className="text-xs text-soft">{k.name}</p>
            </Cell>
            <Cell>{r.service}</Cell>
            <Cell>{r.reverseProxy ?? "—"}</Cell>
            <Cell>
              <Tag tone={!r.accepted ? "bad" : r.message ? "warn" : "good"}>{!r.accepted ? "rejected" : r.message ? "pending" : "accepted"}</Tag>
              {r.message && <p className="mt-1 max-w-sm text-xs text-soft">{r.message}</p>}
            </Cell>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

export function KubernetesClusters() {
  const draft = useDraft();
  const { manage } = useRights();
  const inDialog = useContext(Making);
  const status = useClusters();
  const [connect, setConnect] = useState<{ cluster: string; user: string } | null>(null);
  const others = (status.data ?? []).slice(1);
  const state: Column = {
    head: "Operator",
    live: true,
    cell: (i) => {
      const now = others.find((k) => k.name === i.name);
      if (!now) return <span className="text-soft">commit first</span>;
      if (i.disabled) return <span className="text-soft">—</span>;
      return (
        <>
          <Tag tone={now.connected ? "good" : now.updated ? "bad" : "warn"}>{now.connected ? "connected" : now.updated ? "not heard" : "not connected yet"}</Tag>
          {now.updated && !now.connected && <p className="mt-1 text-xs text-soft">since {when(now.updated)}. The last servers stay in use</p>}
          {!!now.leftOut && <p className="mt-1 text-xs text-bad">{now.leftOut} addresses are not in this zone and are not used</p>}
        </>
      );
    },
  };
  const pools = draft.data?.config.serverPools ?? [];
  return (
    <>
      <CollectionPage
        name="kubernetesClusters"
        noun="cluster"
        title="Kubernetes clusters"
        about="Kubernetes clusters of your own, such as K3s, Talos or a managed one. An operator in the cluster tells this firewall about its services, pods, Ingresses, HTTPRoutes and certificates. Load balancers can follow its services, and a reverse proxy can answer for its Ingresses, both without a commit. When the operator is silent, the last known servers stay in use."
        empty="No clusters yet."
        fresh={() => ({ name: "", zone: "" })}
        columns={[
          nameColumn,
          { head: "Zone", cell: (i) => String(i.zone || "—") },
          state,
          {
            head: "",
            live: true,
            cell: (i) =>
              manage && scope.kind === "own" && i.user && !i.disabled && others.some((k) => k.name === i.name) ? (
                <Button onClick={() => setConnect({ cluster: String(i.name), user: String(i.user) })}>Connect</Button>
              ) : null,
          },
        ]}
        fields={[
          nameField,
          { key: "zone", label: "Node zone", type: "choice", options: names("zones"), help: { text: "The firewall only uses addresses of this zone, whatever the cluster says. So a cluster cannot open a way to other zones or to the firewall itself. Example: servers", doc: "kubernetes#install" } },
          {
            key: "user",
            label: "Operator user",
            type: "choice",
            none: "Any user with the role updater",
            options: making((c) => c.users.filter((u) => u.role === "updater").map((u) => ({ value: u.name })), { kind: "users", with: { role: "updater" } }),
            help: { text: "The operator signs in with a token of this user, who needs the role updater. Nobody else can then change what the firewall knows about the cluster. Empty means every user with the role updater, and hides the button Connect", doc: "kubernetes#install" },
          },
          descriptionField,
          { key: "disabled", label: "Turned off", type: "check" },
        ]}
      />
      {!inDialog && (
        <>
          <Routes of={others} />
          <Services
            of={others}
            follows={(cluster, s) => pools.filter((p) => p.kubernetes?.cluster === cluster && p.kubernetes.service === s.name && (p.kubernetes.namespace || "default") === s.namespace).map((p) => p.name)}
          />
        </>
      )}
      {connect && <Connect {...connect} onClose={() => setConnect(null)} />}
    </>
  );
}
