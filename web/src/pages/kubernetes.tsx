import { Trash2, Upload, X } from "lucide-react";
import { useState } from "react";
import { client, take, useAction, useDraft, useRights } from "../api";
import { type Field, Input, type Item } from "../form";
import { making } from "../making";
import { certificates, ports } from "../objects";
import type { components } from "../schema";
import { Button, Cell, Choice, Dialog, IconButton, Notice, Panel, Table } from "../ui";
import { names } from "./collections";

type Result = components["schemas"]["KubernetesResult"];
type Kind = "compose" | "kubernetes" | "helm";

const kinds: { value: Kind; label: string }[] = [
  { value: "compose", label: "Docker Compose" },
  { value: "kubernetes", label: "Kubernetes manifest" },
  { value: "helm", label: "Helm chart" },
];

const name: Field = { key: "name", label: "Project name", placeholder: "From the file or chart", help: "Prefix of its pods, up to 20 lowercase letters, digits and dashes, such as wiki. Importing the same name again updates the project: services that are no longer in it are removed, volumes stay. Empty: the name in the file or of the chart" };
const fields: Record<Kind, Field[]> = {
  compose: [
    { key: "text", label: "Compose file", type: "file", placeholder: "services:\n  web:\n    image: ...", help: { text: "compose.yaml or docker-compose.yml. Services become pods with an address each. Images have to come from a registry, as build is not supported", doc: "containers#docker-compose" } },
    name,
    { key: "values", label: "Environment file (.env)", type: "file", placeholder: "NAME=value", help: "Values for ${NAME} in the Compose file, one NAME=value on each line" },
  ],
  kubernetes: [{ key: "text", label: "Manifest", type: "file", placeholder: "apiVersion: apps/v1\nkind: Deployment\n...", help: { text: "YAML, with --- between resources. Deployment, StatefulSet, DaemonSet, Pod, Service, Ingress, ConfigMap, Secret and PersistentVolumeClaim are supported", doc: "containers#kubernetes-manifests" } }],
  helm: [
    { key: "chart", label: "Chart", placeholder: "oci://registry-1.docker.io/bitnamicharts/redis", help: { text: "OCI reference such as oci://registry-1.docker.io/bitnamicharts/redis, URL of a .tgz archive, or the name of a chart in the repository, such as grafana. Only public registries", doc: "containers#helm-charts" } },
    { key: "repository", label: "Repository URL", placeholder: "https://grafana.github.io/helm-charts", show: (i) => !String(i.chart ?? "").includes("://") },
    { key: "version", label: "Version", placeholder: "Latest", help: "Chart version, such as 28.3.20. Empty: the latest stable version" },
    name,
    { key: "values", label: "Values", type: "file", placeholder: "service:\n  type: LoadBalancer", help: "Overrides for values.yaml of the chart, in YAML. Empty: its defaults" },
  ],
};

const rest: Field[] = [
  { key: "from", label: "Allowed source zones", type: "list", only: true, options: names("zones"), help: "Zones that reach its published ports, LoadBalancer and NodePort services and ingresses. Adds a policy per zone. Required if it publishes any" },
  { key: "firewallAddress", label: "Port mapping on the firewall address", type: "check", help: "On: destination NAT from the addresses of the firewall in the allowed zones, such as 192.168.1.1:8080. Off: each service gets a virtual IP of its own from IPAM. Ingresses always use the reverse proxy" },
  { key: "certificate", label: "Certificate", type: "choice", none: "By ingress hostname", options: certificates, help: "TLS certificate for its ingresses. Empty: the certificate that matches the hostname or secretName of the ingress" },
  {
    key: "interface",
    label: "Bridge",
    type: "choice",
    none: "Container network",
    options: making((c) => ports(c, c.interfaces.filter((i) => i.type === "bridge" && i.mode === "static")), { kind: "interfaces", with: { type: "bridge", mode: "static" } }),
  },
];

/** A button that takes files. */
function Choose({ label, accept, several, directory, onChoose }: { label: string; accept?: string; several?: boolean; directory?: boolean; onChoose: (files: File[]) => unknown }) {
  return (
    <label className="az-btn az-btn--secondary cursor-pointer focus-within:outline-2">
      <Upload size={16} aria-hidden /> {label}
      <input
        type="file"
        aria-label={label}
        accept={accept}
        multiple={several}
        {...(directory ? { webkitdirectory: "" } : {})}
        className="sr-only"
        onChange={(e) => {
          const l = [...(e.target.files ?? [])];
          e.target.value = ""; // the same file can be chosen again
          onChoose(l);
        }}
      />
    </label>
  );
}

const base64 = async (f: File) => {
  const url = await new Promise<string>((done, failed) => {
    const r = new FileReader();
    r.onload = () => done(String(r.result));
    r.onerror = () => failed(r.error);
    r.readAsDataURL(f);
  });
  return url.slice(url.indexOf(",") + 1);
};

function Chosen({ name, onRemove }: { name: string; onRemove: () => void }) {
  return (
    <li className="flex items-center gap-2 font-mono text-xs">
      <span className="break-all">{name}</span>
      <IconButton label={`Remove ${name}`} onClick={onRemove}>
        <X size={14} />
      </IconButton>
    </li>
  );
}

function Apply({ onClose }: { onClose: () => void }) {
  const draft = useDraft();
  const [kind, setKind] = useState<Kind>("compose");
  const [item, setItem] = useState<Item>({ from: [], firewallAddress: true });
  const [files, setFiles] = useState<{ name: string; text: string }[]>([]);
  const [archive, setArchive] = useState<{ name: string; data: string } | null>(null);
  const [done, setDone] = useState<Result | null>(null);
  const addFiles = async (l: File[]) => {
    const more = await Promise.all(l.map(async (f) => ({ name: f.webkitRelativePath || f.name, text: await f.text() })));
    setFiles((old) => [...old.filter((o) => !more.some((m) => m.name === o.name)), ...more]);
  };
  const apply = useAction(() => {
    const word = (key: string) => String(item[key] ?? "").trim() || undefined;
    const helm = kind === "helm";
    return take(
      client.POST("/kubernetes-files", {
        body: {
          text: helm ? undefined : String(item.text ?? ""),
          name: kind === "kubernetes" ? undefined : word("name"),
          values: kind === "kubernetes" ? undefined : word("values"),
          files: kind === "compose" && files.length > 0 ? files : undefined,
          chart: helm && !archive ? word("chart") : undefined,
          repository: helm && !archive && !word("chart")?.includes("://") ? word("repository") : undefined,
          version: helm && !archive ? word("version") : undefined,
          archive: helm ? archive?.data : undefined,
          from: item.from as string[],
          firewallAddress: !!item.firewallAddress,
          certificate: word("certificate"),
          interface: word("interface"),
        },
      }),
    );
  });
  if (!draft.data) return null;
  if (done) {
    return (
      <Dialog title={done.name ? `${done.name} is in the draft` : "The manifest is in the draft"} onClose={onClose}>
        <div className="space-y-4 text-sm">
          <p>Commit to pull the images and start {done.containers.join(", ")}.</p>
          {done.offered.length > 0 && (
            <div>
              <p>Endpoints:</p>
              <ul className="mt-1 list-disc space-y-1 pl-5 font-mono text-xs break-all">
                {done.offered.map((o) => (
                  <li key={o}>{o}</li>
                ))}
              </ul>
            </div>
          )}
          {done.notes.map((n) => (
            <p key={n} className="text-soft">
              {n}
            </p>
          ))}
          <div className="flex justify-end border-t border-line pt-4">
            <Button look="main" onClick={onClose}>
              Close
            </Button>
          </div>
        </div>
      </Dialog>
    );
  }
  const empty = kind === "helm" ? !archive && !String(item.chart ?? "").trim() : !String(item.text ?? "").trim();
  const input = (f: Field) => <Input key={f.key} field={f} item={item} config={draft.data!.config} onChange={(v) => setItem((i) => ({ ...i, [f.key]: v }))} />;
  const shown = fields[kind].filter((f) => (f.show?.(item) ?? true) && !(archive && kind === "helm" && ["chart", "repository", "version"].includes(f.key)));
  return (
    <Dialog title="Import project" onClose={onClose} wide>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          apply.mutate(undefined, { onSuccess: setDone });
        }}
      >
        <Choice
          label="Source"
          value={kind}
          options={kinds}
          onChange={(k) => {
            apply.reset();
            setKind(k);
          }}
        />
        <div className="grid items-start gap-x-8 gap-y-4 md:grid-cols-2">
          <div className="space-y-4">
            {shown.map(input)}
            {kind === "compose" && (
              <div className="space-y-2">
                <div className="flex flex-wrap gap-2">
                  <Choose label="Referenced files" several onChoose={addFiles} />
                  <Choose label="Referenced directory" directory onChoose={addFiles} />
                </div>
                <ul>
                  {files.map((f) => (
                    <Chosen key={f.name} name={f.name} onRemove={() => setFiles((l) => l.filter((x) => x !== f))} />
                  ))}
                </ul>
              </div>
            )}
            {kind === "helm" &&
              (archive ? (
                <ul>
                  <Chosen name={archive.name} onRemove={() => setArchive(null)} />
                </ul>
              ) : (
                <Choose label="Upload chart archive (.tgz)" accept=".tgz,.gz" onChoose={([f]) => f && void base64(f).then((data) => setArchive({ name: f.name, data }))} />
              ))}
          </div>
          <div className="space-y-4">{rest.filter((f) => f.key !== "certificate" || kind !== "compose").map(input)}</div>
        </div>
        {/* Next to the button, because the form can be longer than the screen. */}
        {apply.error && (
          <div ref={(e) => e?.scrollIntoView({ block: "nearest" })}>
            <Notice tone="bad">
              <span className="whitespace-pre-line">{apply.error.message}</span>
            </Notice>
          </div>
        )}
        <div className="flex flex-wrap justify-end gap-2 border-t border-line pt-4">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={apply.isPending || empty}>
            {apply.isPending && kind === "helm" ? "Rendering…" : "Add to draft"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

const madeBy = /^From a (Docker Compose file|Kubernetes file|Helm chart), pod ([^/]+)\/[^,]+(?:, (.+))?$/;

/** What files and charts made, and a way to add more. */
export function KubernetesFile() {
  const { operate } = useRights();
  const draft = useDraft();
  const [open, setOpen] = useState(false);
  const [asked, setAsked] = useState<string | null>(null);
  const remove = useAction((name: string) => take(client.DELETE("/installed-apps/{name}", { params: { path: { name } } })));
  const made = new Map<string, { kind: string; chart?: string; containers: string[] }>();
  for (const c of draft.data?.config.containers ?? []) {
    const m = madeBy.exec(c.description ?? "");
    if (!m) continue;
    const entry = made.get(m[2]!) ?? { kind: m[1]!, chart: m[3], containers: [] };
    entry.containers.push(c.name);
    made.set(m[2]!, entry);
  }
  return (
    <Panel title="Imported projects" className="mt-4" about={{ text: "Pods, policies and virtual IPs made from a Docker Compose file, a Kubernetes manifest or a Helm chart. They are ordinary settings in the draft, not objects in Kubernetes. Importing the same project name again updates it. Removing a project keeps its volumes.", doc: "containers#import-docker-compose-kubernetes-and-helm" }} actions={operate && <Button onClick={() => setOpen(true)}>Import project</Button>}>
      <Table head={["Project", "Source", "Pods", ""]} empty="No Docker Compose file, Kubernetes manifest or Helm chart imported.">
        {[...made].map(([n, m]) => (
          <tr key={n}>
            <Cell className="font-medium">{n}</Cell>
            <Cell>
              {m.kind}
              {m.chart && <p className="font-mono text-xs text-soft">{m.chart}</p>}
            </Cell>
            <Cell className="font-mono text-xs">{m.containers.join(", ")}</Cell>
            <Cell className="w-0 py-1">
              {operate && (
                <IconButton
                  label={`Remove ${n}`}
                  onClick={() => {
                    remove.reset();
                    setAsked(n);
                  }}
                >
                  <Trash2 size={16} />
                </IconButton>
              )}
            </Cell>
          </tr>
        ))}
      </Table>
      {open && <Apply onClose={() => setOpen(false)} />}
      {asked && (
        <Dialog title={`Remove ${asked}`} onClose={() => setAsked(null)}>
          <div className="space-y-4 text-sm">
            {remove.error && <Notice tone="bad">{remove.error.message}</Notice>}
            <p>Its pods, policies and virtual IPs are removed on commit. Its volumes stay until you delete them.</p>
            <div className="flex justify-end gap-2 border-t border-line pt-4">
              <Button onClick={() => setAsked(null)}>Cancel</Button>
              <Button look="main" disabled={remove.isPending} onClick={() => remove.mutate(asked, { onSuccess: () => setAsked(null) })}>
                Remove
              </Button>
            </div>
          </div>
        </Dialog>
      )}
    </Panel>
  );
}
