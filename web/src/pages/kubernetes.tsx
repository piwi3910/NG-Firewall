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
  { value: "kubernetes", label: "Kubernetes" },
  { value: "helm", label: "Helm chart" },
];

const name: Field = { key: "name", label: "Name", placeholder: "As the file or chart says", help: "Its containers begin with this. The same name again changes what is there" };
const fields: Record<Kind, Field[]> = {
  compose: [
    { key: "text", label: "File", type: "file", placeholder: "services:\n  web:\n    image: ...", help: "compose.yaml or docker-compose.yml" },
    name,
    { key: "values", label: "Variables", type: "file", placeholder: "NAME=value", help: "What is in the file .env, if there is one" },
  ],
  kubernetes: [{ key: "text", label: "File", type: "file", placeholder: "apiVersion: apps/v1\nkind: Deployment\n...", help: "In YAML. It can have several parts with --- between them" }],
  helm: [
    { key: "chart", label: "Chart", placeholder: "oci://registry-1.docker.io/bitnamicharts/redis", help: "An address, or its name in the repository below" },
    { key: "repository", label: "Repository", placeholder: "https://grafana.github.io/helm-charts", help: "Not for oci://", show: (i) => !String(i.chart ?? "").includes("://") },
    { key: "version", label: "Version", placeholder: "The newest" },
    name,
    { key: "values", label: "Values", type: "file", placeholder: "service:\n  type: LoadBalancer", help: "values.yaml, with what differs from the chart" },
  ],
};

const rest: Field[] = [
  { key: "from", label: "Who may use what it offers", type: "list", only: true, options: names("zones"), help: "Zones that reach its ports, load balancers and ingresses. A policy is added for each" },
  { key: "firewallAddress", label: "Offer it at the address of the firewall", type: "check", help: "Otherwise each service gets an address of its own" },
  { key: "certificate", label: "Certificate", type: "choice", none: "The one with the name of the ingress", options: certificates, help: "For its ingresses" },
  {
    key: "interface",
    label: "Bridge",
    type: "choice",
    none: "The network for apps",
    options: making((c) => ports(c, c.interfaces.filter((i) => i.type === "bridge" && i.mode === "static")), { kind: "interfaces", with: { type: "bridge", mode: "static" } }),
  },
];

/** A button that takes files. */
function Choose({ label, accept, several, onChoose }: { label: string; accept?: string; several?: boolean; onChoose: (files: File[]) => void }) {
  return (
    <label className="az-btn az-btn--secondary cursor-pointer focus-within:outline-2">
      <Upload size={16} aria-hidden /> {label}
      <input
        type="file"
        aria-label={label}
        accept={accept}
        multiple={several}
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
      <Dialog title={done.name ? `${done.name} is in the draft` : "The file is in the draft"} onClose={onClose}>
        <div className="space-y-4 text-sm">
          <p>Commit the draft to download and start {done.containers.join(", ")}.</p>
          {done.offered.length > 0 && (
            <div>
              <p>Then reach it at:</p>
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
          <div className="flex justify-end border-t border-line pt-5">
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
    <Dialog title="Add from a file or chart" onClose={onClose} wide>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          apply.mutate(undefined, { onSuccess: setDone });
        }}
      >
        <Choice
          label="Kind"
          value={kind}
          options={kinds}
          onChange={(k) => {
            apply.reset();
            setKind(k);
          }}
        />
        {apply.error && (
          <Notice tone="bad">
            <span className="whitespace-pre-line">{apply.error.message}</span>
          </Notice>
        )}
        <div className="grid items-start gap-x-8 gap-y-5 md:grid-cols-2">
          <div className="space-y-5">
            {shown.map(input)}
            {kind === "compose" && (
              <div className="space-y-2">
                <Choose label="Files that it names" several onChoose={(l) => void Promise.all(l.map(async (f) => ({ name: f.name, text: await f.text() }))).then((more) => setFiles((old) => [...old.filter((o) => !more.some((m) => m.name === o.name)), ...more]))} />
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
                <Choose label="Use a .tgz file instead" accept=".tgz,.gz" onChoose={([f]) => f && void base64(f).then((data) => setArchive({ name: f.name, data }))} />
              ))}
          </div>
          <div className="space-y-5">{rest.filter((f) => f.key !== "certificate" || kind !== "compose").map(input)}</div>
        </div>
        <div className="flex flex-wrap justify-end gap-2 border-t border-line pt-5">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={apply.isPending || empty}>
            {apply.isPending && kind === "helm" ? "Reading the chart…" : "Add to draft"}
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
    <Panel title="From files and charts" actions={operate && <Button onClick={() => setOpen(true)}>Add from a file or chart</Button>}>
      <Table head={["Name", "Made from", "Containers", ""]} empty="Docker Compose files, Kubernetes files and Helm charts become containers and policies here.">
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
            <p>Its containers, policies and addresses go with the next commit. Its data stays until you delete it.</p>
            <div className="flex justify-end gap-2 border-t border-line pt-5">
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
