import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Download, KeyRound, Send } from "lucide-react";
import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { address, curl, type Doc, example, inside, limits, matches, type Operation, operations, type Parameter, shape, type Shape, typeOf } from "../apidoc";
import { base, client, take, useSession, useStatus } from "../api";
import { Select } from "../picker";
import { scope } from "../scope";
import { Button, bytes, Choice, CopyButton, Dialog, Notice, PageHead, Panel, Tag } from "../ui";

const tones = { get: "plain", post: "good", put: "warn", patch: "warn", delete: "bad" } as const;
const Method = ({ of: m }: { of: string }) => (
  <span className="inline-flex w-16 shrink-0">
    <Tag tone={tones[m as keyof typeof tones]} mono>{m.toUpperCase()}</Tag>
  </span>
);

/** Text of the API file: paragraphs, with names between backticks. */
function Words({ children, className = "" }: { children?: string; className?: string }) {
  if (!children) return null;
  const code = (s: string) => s.split("`").map((t, i): ReactNode => (i % 2 ? <code key={i} className="font-mono text-ink">{t}</code> : t));
  return <div className={`max-w-4xl space-y-2 text-sm text-ink-2 ${className}`}>{children.trim().split(/\n\s*\n/).map((p, i) => <p key={i}>{code(p)}</p>)}</div>;
}

const said = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));

/** The properties of a shape. Each opens what is inside it. */
function Properties({ doc, of }: { doc: Doc; of: Shape }) {
  const [open, setOpen] = useState<string[]>([]);
  return (
    <ul className="divide-y divide-line">
      {Object.entries(of.properties ?? {}).map(([name, s]) => {
        const x = shape(doc, s);
        const more = inside(doc, s);
        const shown = open.includes(name);
        const facts = [...limits(x), ...(x.default !== undefined ? [`default ${said(x.default)}`] : [])];
        const values = x.enum ?? (x.items && shape(doc, x.items).enum);
        return (
          <li key={name} className="py-1.5 text-sm">
            <div className="flex flex-wrap items-baseline gap-x-2">
              {more ? (
                <button type="button" aria-expanded={shown} className="font-mono text-link" onClick={() => setOpen(shown ? open.filter((o) => o !== name) : [...open, name])}>
                  {shown ? <ChevronDown size={13} aria-hidden className="mr-1 inline align-[-2px]" /> : <ChevronRight size={13} aria-hidden className="mr-1 inline align-[-2px]" />}
                  {name}
                </button>
              ) : (
                <span className="pl-[17px] font-mono text-ink">{name}</span>
              )}
              <span className="text-soft">{typeOf(doc, s)}</span>
              {of.required?.includes(name) && <span className="text-xs text-warn">required</span>}
              {facts.map((f) => <span key={f} className="font-mono text-xs break-all text-soft">{f}</span>)}
            </div>
            {values && <p className="mt-0.5 pl-[17px] font-mono text-xs break-words text-soft">{values.map(said).join(" | ")}</p>}
            <Words className="mt-0.5 pl-[17px]">{x.description}</Words>
            {more && shown && (
              <div className="mt-1 ml-[6px] border-l border-line pl-3">
                <Properties doc={doc} of={more} />
              </div>
            )}
          </li>
        );
      })}
    </ul>
  );
}

/** A whole shape, which may be a list or a single value. */
function Whole({ doc, of }: { doc: Doc; of: Shape }) {
  const x = inside(doc, of);
  return (
    <>
      <p className="font-mono text-xs text-soft">{typeOf(doc, of)}</p>
      {x && <Properties doc={doc} of={x} />}
    </>
  );
}

const Heading = ({ children }: { children: ReactNode }) => <h4 className="mb-1.5 text-sm font-semibold">{children}</h4>;

function ParameterInput({ doc, of: p, value, onChange }: { doc: Doc; of: Parameter; value: string; onChange: (v: string) => void }) {
  const x = shape(doc, p.schema ?? {});
  const fixed = x.type === "boolean" ? ["true", "false"] : x.enum?.map(String);
  const normal = x.default !== undefined ? said(x.default) : "";
  return (
    <div className="min-w-0">
      <p className="mb-1 flex flex-wrap items-baseline gap-x-2 text-sm">
        <span className="font-mono text-ink">{p.name}</span>
        <span className="text-xs text-soft">{[p.in, typeOf(doc, p.schema ?? {}), ...limits(x)].join(", ")}</span>
        {p.required && <span className="text-xs text-warn">required</span>}
      </p>
      {fixed ? (
        <Select label={p.name} value={value} options={[...(p.required ? [] : [{ value: "", label: normal ? `Default, ${normal}` : "Not sent" }]), ...fixed.map((v) => ({ value: v }))]} onChange={onChange} />
      ) : (
        <input aria-label={p.name} className="field font-mono" value={value} placeholder={normal} onChange={(e) => onChange(e.target.value)} />
      )}
      <Words className="mt-1 text-xs!">{p.description}</Words>
    </div>
  );
}

type Result = { status: number; text: string; ms: number; size: number; type: string; body?: string; file?: { url: string; name: string } };

/** Longer answers are only a file, because a browser gets slow with them. */
const readable = 2_000_000;

/** What came back, as text or as a file. */
async function result(r: Response, started: number, path: string): Promise<Result> {
  const blob = await r.blob();
  const type = (r.headers.get("Content-Type") ?? "").split(";")[0]!;
  const out: Result = { status: r.status, text: r.statusText, ms: Math.round(performance.now() - started), size: blob.size, type };
  if (!blob.size) return out;
  if (blob.size <= readable && /json|^text\/|xml|pem/.test(type)) {
    out.body = await blob.text();
    if (type === "application/json") {
      try {
        out.body = JSON.stringify(JSON.parse(out.body), null, 2);
      } catch {
        // Shown as it came.
      }
    }
  }
  const named = /filename="?([^";]+)/.exec(r.headers.get("Content-Disposition") ?? "")?.[1];
  out.file = { url: URL.createObjectURL(blob), name: named ?? `${path.split("?")[0]!.split("/").pop()}${type === "application/json" ? ".json" : ""}` };
  return out;
}

function Details({ doc, of: o, token }: { doc: Doc; of: Operation; token?: string }) {
  const cache = useQueryClient();
  const role = useSession().data?.role;
  const status = useStatus();
  const [values, setValues] = useState<Record<string, string>>(() => Object.fromEntries(o.parameters.filter((p) => p.required && p.schema).map((p) => [p.name, String(example(doc, p.schema!) || "")])));
  const json = o.body?.type === "application/json";
  const [body, setBody] = useState(() => (o.body && json ? JSON.stringify(example(doc, o.body.schema), null, 2) : ""));
  const [file, setFile] = useState<File>();
  const [asking, setAsking] = useState(false);
  const [running, setRunning] = useState<AbortController>();
  const [got, setGot] = useState<Result>();
  const [error, setError] = useState("");
  // A file that is shown no longer must not stay in memory.
  useEffect(() => () => void (got?.file && URL.revokeObjectURL(got.file.url)), [got]);
  const now = useRef<AbortController>(undefined);
  useEffect(() => () => now.current?.abort(), []);

  const { url, missing } = address(o, values);
  let wrong = "";
  if (json && body.trim()) {
    try {
      JSON.parse(body);
    } catch (e) {
      wrong = (e as Error).message;
    }
  }
  const why =
    o.elsewhere === "socket" ? "This opens a WebSocket, which needs a program of its own."
    : o.elsewhere === "redirect" ? "This belongs to signing in through another service."
    : token !== undefined && !token && !o.open ? "Enter the API token above."
    : token !== undefined && o.sessionOnly ? "This does not work with an API token."
    : token === undefined && o.roles && !o.roles.includes(role ?? "") ? `Your role${role ? `, ${role},` : ""} does not allow this.`
    : missing.length ? `Fill in ${missing.join(", ")}.`
    : wrong ? `The body is not valid JSON. ${wrong}`
    : o.body && !json && !file ? "Choose a file."
    : "";

  const send = async () => {
    setAsking(false);
    setError("");
    setGot(undefined);
    const c = new AbortController();
    now.current = c;
    setRunning(c);
    try {
      const started = performance.now();
      const r = await fetch(base + url, {
        method: o.method.toUpperCase(), signal: c.signal, credentials: token === undefined ? "same-origin" : "omit",
        headers: { ...(token && { Authorization: `Bearer ${token}` }), ...(o.body && (file || body.trim()) && { "Content-Type": o.body.type }) },
        body: o.body ? (json ? body.trim() || undefined : file) : undefined,
      });
      setGot(await result(r, started, url));
      if (o.method !== "get") void cache.invalidateQueries({ predicate: (q) => q.queryKey[0] !== "api-description" });
    } catch (e) {
      if (!c.signal.aborted) setError(`No answer: ${(e as Error).message}`);
    }
    setRunning((r) => (r === c ? undefined : r));
  };
  const fill = async () => {
    setError("");
    try {
      const d = await take(client.GET("/config/draft"));
      setBody(JSON.stringify({ revision: d.revision, config: d.config }, null, 2));
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const command = curl(o, window.location.origin + base + url, body.trim());
  const firewall = scope.kind === "firewall" ? scope.name : (status.data?.hostname ?? "this firewall");

  return (
    <div className="space-y-4 border-t border-line bg-page px-4 py-4">
      <Words>{o.description}</Words>
      <p className="flex flex-wrap items-center gap-1.5 text-sm text-soft">
        {o.open ? "Works without signing in" : o.roles ? <>Roles {o.roles.map((r) => <Tag key={r}>{r}</Tag>)}</> : "For everyone who signed in"}
        {o.sessionOnly && <Tag tone="warn">Not with an API token</Tag>}
        <span className="ml-auto font-mono text-xs">{o.id}</span>
      </p>

      {o.parameters.length > 0 && (
        <section>
          <Heading>Parameters</Heading>
          <div className="grid gap-x-5 gap-y-3 md:grid-cols-2 xl:grid-cols-3">
            {o.parameters.map((p) => <ParameterInput key={p.name} doc={doc} of={p} value={values[p.name] ?? ""} onChange={(v) => setValues({ ...values, [p.name]: v })} />)}
          </div>
        </section>
      )}

      {o.body && (
        <section>
          <Heading>Body</Heading>
          {json ? (
            <div className="grid items-start gap-5 lg:grid-cols-2">
              <div className="min-w-0">
                <textarea data-private aria-label="Body" aria-invalid={Boolean(wrong)} spellCheck={false} className="field min-h-32 font-mono text-sm" rows={Math.min(24, body.split("\n").length + 1)} value={body} onChange={(e) => setBody(e.target.value)} />
                {o.id === "putDraft" && <Button onClick={() => void fill()}>Insert the current draft</Button>}
              </div>
              <div className="max-h-[32rem] min-w-0 overflow-auto"><Whole doc={doc} of={o.body.schema} /></div>
            </div>
          ) : (
            <input aria-label="File" type="file" className="field max-w-md" onChange={(e) => setFile(e.target.files?.[0])} />
          )}
        </section>
      )}

      <section className="space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          {running ? (
            <Button onClick={() => (running.abort(), setRunning(undefined))}>Stop</Button>
          ) : (
            !o.elsewhere && (
              <Button look="main" disabled={Boolean(why)} onClick={() => (o.method === "get" ? void send() : setAsking(true))}>
                <Send size={15} aria-hidden /> Send
              </Button>
            )
          )}
          {why && <span className="text-sm text-soft">{why}</span>}
          {running && <span role="status" className="text-sm text-soft">Waiting for the answer…</span>}
        </div>
        {error && <Notice tone="bad">{error}</Notice>}
        {got && (
          <div role="region" aria-label="Answer" className="overflow-hidden rounded-md border border-line bg-panel">
            <div className="flex flex-wrap items-center gap-3 border-b border-line px-3 py-2 text-sm">
              <Tag tone={got.status < 400 ? "good" : "bad"} mono>{`${got.status} ${got.text}`.trim()}</Tag>
              <span className="text-soft tabular-nums">{[`${got.ms} ms`, bytes(got.size), got.type].filter(Boolean).join(", ")}</span>
              <span className="ml-auto flex gap-2">
                {got.body && <CopyButton key={got.ms} text={got.body} />}
                {got.file && <a className="az-btn az-btn--secondary" href={got.file.url} download={got.file.name}><Download size={15} aria-hidden /> Download</a>}
              </span>
            </div>
            {got.body ? <pre data-private className="max-h-[32rem] overflow-auto p-3 font-mono text-sm">{got.body}</pre> : <p className="p-3 text-sm text-soft">{got.size ? "Download the file to see it." : "The answer is empty."}</p>}
          </div>
        )}
      </section>

      {!o.elsewhere && (
        <section>
          <div className="mb-1.5 flex items-center justify-between gap-3">
            <h4 className="text-sm font-semibold">curl</h4>
            <CopyButton key={command} text={command} />
          </div>
          <pre data-private className="max-h-60 overflow-auto rounded-md border border-line bg-panel p-3 font-mono text-sm">{command}</pre>
        </section>
      )}

      <section>
        <Heading>Responses</Heading>
        <ul className="divide-y divide-line rounded-md border border-line bg-panel">
          {o.answers.map((a) => (
            <li key={a.code} className="px-3 py-2">
              <p className="flex flex-wrap items-baseline gap-x-3 text-sm">
                <span className="w-14 font-mono">{a.code === "default" ? "Error" : a.code}</span>
                <span className="text-ink-2">{a.description}</span>
                {a.type && <span className="font-mono text-xs text-soft">{a.type}</span>}
              </p>
              {a.schema && a.type?.includes("json") && <div className="mt-1 sm:pl-[68px]"><Whole doc={doc} of={a.schema} /></div>}
            </li>
          ))}
        </ul>
      </section>

      {asking && (
        <Dialog title={`Send to ${firewall}?`} onClose={() => setAsking(false)}>
          <div className="space-y-5">
            <p className="flex items-center gap-2 font-mono text-sm break-all"><Method of={o.method} /> {url}</p>
            <p>{o.summary}. This is a real request and takes effect on the firewall.</p>
            <div className="flex justify-end gap-2">
              <Button onClick={() => setAsking(false)}>Cancel</Button>
              <Button look={o.method === "delete" ? "danger" : "main"} onClick={() => void send()}>Send</Button>
            </div>
          </div>
        </Dialog>
      )}
    </div>
  );
}

/** One line that opens. It scrolls into view when a link leads to it. */
function Entry({ open, onOpen, head, children }: { open: boolean; onOpen: () => void; head: ReactNode; children: ReactNode }) {
  const ref = useRef<HTMLLIElement>(null);
  const first = useRef(open);
  useEffect(() => {
    if (first.current) ref.current?.scrollIntoView({ block: "start" });
  }, []);
  return (
    <li ref={ref} className="scroll-mt-[calc(var(--bar)+8px)]">
      <button type="button" aria-expanded={open} className="flex w-full flex-wrap items-center gap-x-3 gap-y-0.5 px-4 py-2 text-left text-sm hover:bg-hover" onClick={onOpen}>
        {head}
      </button>
      {open && children}
    </li>
  );
}

function Operations({ doc, search, token }: { doc: Doc; search: string; token?: string }) {
  const [query, setQuery] = useSearchParams();
  const chosen = query.get("op") ?? "";
  const all = useMemo(() => operations(doc), [doc]);
  const [opened, setOpened] = useState<string[]>(() => all.filter((o) => o.id === chosen).map((o) => o.tag));
  const found = search.trim() ? all.filter((o) => matches(o, search.trim())) : all;
  const choose = (id: string) =>
    setQuery((q) => {
      if (id === chosen) q.delete("op");
      else q.set("op", id);
      return q;
    }, { replace: true });
  const tags = [...(doc.tags ?? [])];
  for (const o of all) if (!tags.some((t) => t.name === o.tag)) tags.push({ name: o.tag });
  return (
    <div>
      {found.length === 0 && <p className="px-4 py-8 text-center text-sm text-soft">Nothing matches.</p>}
      {tags.map((t) => {
        const list = found.filter((o) => o.tag === t.name);
        if (!list.length) return null;
        const open = search.trim() !== "" || opened.includes(t.name);
        return (
          <section key={t.name} aria-label={t.name} className="border-t border-line first:border-t-0">
            <h2>
              <button type="button" aria-expanded={open} disabled={search.trim() !== ""} className="flex w-full items-center gap-2 px-4 py-2.5 text-left hover:bg-hover" onClick={() => setOpened(open ? opened.filter((x) => x !== t.name) : [...opened, t.name])}>
                {open ? <ChevronDown size={15} aria-hidden /> : <ChevronRight size={15} aria-hidden />}
                <span className="shrink-0 font-semibold">{t.name}</span>
                <span className="min-w-0 truncate text-sm text-soft max-sm:hidden">{t.description}</span>
                <span className="ml-auto text-sm text-soft tabular-nums">{list.length}</span>
              </button>
            </h2>
            {open && (
              <ul className="divide-y divide-line border-t border-line">
                {list.map((o) => (
                  <Entry key={o.id} open={o.id === chosen} onOpen={() => choose(o.id)} head={<><Method of={o.method} />{" "}<span className="font-mono break-all text-ink">{o.path}</span>{" "}<span className="text-soft">{o.summary}</span></>}>
                    <Details doc={doc} of={o} token={token} />
                  </Entry>
                ))}
              </ul>
            )}
          </section>
        );
      })}
    </div>
  );
}

function Schemas({ doc, search }: { doc: Doc; search: string }) {
  const [open, setOpen] = useState("");
  const words = search.toLowerCase().split(/\s+/);
  const found = Object.entries(doc.components.schemas).filter(([name, s]) => words.every((w) => `${name} ${s.description ?? ""} ${Object.keys(s.properties ?? {}).join(" ")}`.toLowerCase().includes(w))).sort(([a], [b]) => a.localeCompare(b));
  if (!found.length) return <p className="px-4 py-8 text-center text-sm text-soft">Nothing matches.</p>;
  return (
    <ul className="divide-y divide-line">
      {found.map(([name, s]) => (
        <Entry key={name} open={open === name} onOpen={() => setOpen(open === name ? "" : name)} head={<><span className="font-mono text-ink">{name}</span>{" "}<span className="text-soft">{s.description?.trim().replace(/\s+/g, " ").split(". ")[0]}</span></>}>
          <div className="space-y-2 border-t border-line bg-page px-4 py-3">
            <Words>{s.description}</Words>
            {s.enum && <p className="font-mono text-sm break-words">{s.enum.map(said).join(" | ")}</p>}
            <Whole doc={doc} of={s} />
          </div>
        </Entry>
      ))}
    </ul>
  );
}

/** Every request of the API, from the file that the firewall itself was made from. */
export function ApiDocs() {
  const description = useQuery({ queryKey: ["api-description"], queryFn: async () => (await take(client.GET("/openapi.json"))) as unknown as Doc, staleTime: Infinity });
  const [view, setView] = useState<"operations" | "schemas">("operations");
  const [search, setSearch] = useState("");
  const [by, setBy] = useState<"session" | "token">("session");
  // Only here in memory, so it is gone with the page.
  const [token, setToken] = useState("");
  const doc = description.data;
  return (
    <>
      <PageHead title="API" about={`Base URL ${window.location.origin}${base}`}>
        {scope.kind === "own" && <Link to="/account" className="az-btn az-btn--secondary"><KeyRound size={15} aria-hidden /> API tokens</Link>}
        <a href={`${base}/openapi.json`} download="kuvryn-guard-openapi.json" className="az-btn az-btn--secondary"><Download size={15} aria-hidden /> OpenAPI file</a>
      </PageHead>
      {description.error && <Notice tone="bad">{description.error.message}</Notice>}
      {doc && (
        <Panel title="Requests" hush>
          <div className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-2">
            <input aria-label="Search the API" type="search" className="field max-w-sm py-1.5!" placeholder="Search paths, names and descriptions" value={search} onChange={(e) => setSearch(e.target.value)} />
            <Choice label="Show" value={view} options={[{ value: "operations", label: "Operations" }, { value: "schemas", label: "Schemas" }]} onChange={setView} />
            {view === "operations" && (
              <div className="ml-auto flex flex-wrap items-center gap-2 text-sm max-md:ml-0">
                <span className="text-soft">Send with</span>
                <Choice label="Send with" value={by} options={[{ value: "session", label: "Your session" }, { value: "token", label: "API token" }]} onChange={setBy} />
                {by === "token" && <input aria-label="API token" data-private type="password" autoComplete="off" className="field max-w-56 py-1.5!" placeholder="API token" value={token} onChange={(e) => setToken(e.target.value.trim())} />}
              </div>
            )}
          </div>
          {view === "operations" ? <Operations doc={doc} search={search} token={by === "token" ? token : undefined} /> : <Schemas doc={doc} search={search.trim()} />}
        </Panel>
      )}
    </>
  );
}
