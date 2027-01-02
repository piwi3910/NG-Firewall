import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { Pause, Play } from "lucide-react";
import { useRef, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { base, client, take, useAction, useDraft, useRights } from "../api";
import { choices, type Field, Input, type Item } from "../form";
import { ColumnFilter, FilterBar, type FilterField, type Filters } from "../filters";
import { asks, logPage, toggle, word } from "../search";
import { Button, bytes, Cell, Dialog, Notice, PageHead, Panel, rate, SortHead, Switch, Table, Tag } from "../ui";
import { appChoices, useApps } from "./apps";
import { names, priorities } from "./collections";

const where = (address: string, port?: number) => (port === undefined ? address : address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`);
const numbers = "whitespace-nowrap tabular-nums";
/** Keeps IPv4 on one line, and breaks a long IPv6 address instead of making the table wider than the screen. */
const addresses = "font-mono text-xs wrap-anywhere";

/** Ends every connection, after a question. */
function EndAll() {
  const [asking, setAsking] = useState(false);
  const clear = useAction(() => take(client.DELETE("/status/connections")));
  return (
    <>
      <Button onClick={() => setAsking(true)}>End all connections</Button>
      {asking && (
        <Dialog title="End all connections?" onClose={() => setAsking(false)}>
          <p>Calls, downloads and games in progress stop. Most programs connect again by themselves.</p>
          <p className="mt-2 text-sm text-soft">A commit decides about new connections. Those already allowed go on until they close. End them all to make them pass the policies again.</p>
          {clear.error && <Notice tone="bad">{clear.error.message}</Notice>}
          <div className="mt-5 flex justify-end gap-2">
            <Button onClick={() => setAsking(false)}>Cancel</Button>
            <Button look="danger" disabled={clear.isPending} onClick={() => clear.mutate(undefined, { onSuccess: () => setAsking(false) })}>
              End connections
            </Button>
          </div>
        </Dialog>
      )}
    </>
  );
}

const filterFields: FilterField[] = [
  { field: "device", label: "Device" },
  { field: "source", label: "From", hint: "Address or network, such as 192.168.1.0/24" },
  { field: "destination", label: "To", hint: "Address or network, such as 203.0.113.0/24" },
  { field: "port", label: "To port", hint: "Such as 443 or >1023" },
  { field: "protocol", label: "Protocol" },
  { field: "state", label: "State", show: (v) => v.toLowerCase() },
  { field: "address", label: "From or to", hint: "Address or network" },
  { field: "tag", label: "Traffic tag" },
  { field: "bandwidth", label: "Bandwidth" },
  { field: "received", label: "Received", hint: "Such as >10MB or <1k" },
  { field: "sent", label: "Sent", hint: "Such as >10MB or <1k" },
];

export function LiveTraffic() {
  const [params, setParams] = useSearchParams();
  // Links name an address, a port and so on by themselves.
  const search = [params.get("search"), ...["address", "port", "protocol", "tag"].map((k) => params.get(k) && word(k, params.get(k)!))].filter(Boolean).join(" ");
  const sort = params.get("sort") ?? "-traffic";
  // The services of the firewall talk to each other a lot, which would hide the devices.
  const own = params.has("own");
  const set = (change: Record<string, string>) => setParams({ ...(search && { search }), ...(params.get("sort") && { sort }), ...(own && { own: "yes" }), ...change }, { replace: true });
  const filter = (v: string) => set({ search: v });
  const { operate } = useRights();
  const [live, setLive] = useState(true);
  const [limit, setLimit] = useState(200);
  const query = { search: search || undefined, sort, limit, own };
  const devices = useQuery({ queryKey: ["traffic"], queryFn: () => take(client.GET("/status/traffic")), refetchInterval: live ? 2000 : false });
  const list = useQuery({
    queryKey: ["connections", query],
    queryFn: () => take(client.GET("/status/connections", { params: { query } })),
    refetchInterval: live ? 5000 : false,
    placeholderData: keepPreviousData,
    retry: false,
  });
  const [text, setText] = useState("");
  const words = text.trim().toLowerCase();
  const found = (devices.data ?? []).filter((d) => [d.name, d.address, d.mac, d.interface].some((x) => x?.toLowerCase().includes(words)));
  // Without devices the connections get the whole width.
  const withDevices = devices.isPending || devices.isError || devices.data.length > 0;
  const rows = list.data?.connections ?? [];
  // Few connections have these, so the columns are there only when one does.
  const tags = sort.endsWith("tag") || rows.some((c) => c.tag);
  const bandwidths = sort.endsWith("bandwidth") || rows.some((c) => c.bandwidth);
  const filters: Filters = {
    fields: filterFields,
    search,
    onChange: filter,
    about: "connections",
    load: async (field, rest) => {
      const l = await take(client.GET("/status/connections", { params: { query: { search: rest || undefined, limit: 1, values: 200, own } } }));
      const of = (k: string) => l.top?.find((t) => t.field === k)?.values ?? [];
      if (field !== "address") return of(field);
      const sums = new Map<string, number>();
      for (const v of [...of("source"), ...of("destination")]) sums.set(v.value, (sums.get(v.value) ?? 0) + v.count);
      return [...sums].map(([value, count]) => ({ value, count })).sort((a, b) => b.count - a.count);
    },
  };
  const head = (label: string, field: string, down = false, filtered = true) => (
    <SortHead label={label} field={field} by={sort} down={down} onSort={(v) => set({ sort: v })}>
      {filtered && <ColumnFilter f={filters} field={field} />}
    </SortHead>
  );
  return (
    <>
      <PageHead title="Live traffic" about={`Who uses the line now, and what is connected.${withDevices ? " Choose a device to see its connections." : ""}`}>
        <span className="mr-2 flex items-center gap-2 text-sm text-soft">
          Inside the firewall{list.data?.own !== undefined && ` (${list.data.own.toLocaleString()})`}
          <Switch on={own} label="Show connections of the firewall with itself" onClick={() => setParams({ ...(search && { search }), ...(params.get("sort") && { sort }), ...(!own && { own: "yes" }) }, { replace: true })} />
        </span>
        <Button onClick={() => setLive(!live)}>
          {live ? <Pause size={16} /> : <Play size={16} />} {live ? "Pause" : "Follow"}
        </Button>
        {operate && <EndAll />}
      </PageHead>
      <FilterBar f={filters} first={6} placeholder="Any words, or (device:tablet or port:443) not protocol:udp received:>10MB" />
      {/* Next to each other only where every column of the connections fits. */}
      <div className="@container">
        <div className={`grid grid-cols-[minmax(0,1fr)] gap-3 ${withDevices ? "@min-[1440px]:grid-cols-[380px_minmax(0,1fr)]" : ""}`}>
          {withDevices && (
            <Panel title="Devices" className="self-start [--rest:9999px] @min-[1440px]:[--rest:210px]">
              {(text || (devices.data ?? []).length > 8) && (
                <div className="border-b border-line px-4 py-2">
                  <input aria-label="Search devices" type="search" className="field py-1.5!" placeholder="Name or address" value={text} onChange={(e) => setText(e.target.value)} />
                </div>
              )}
              <Table filtered sorts head={["Device", "Receiving", "Sending", "Open"]} empty={devices.error?.message ?? (devices.isPending ? "Measuring…" : "Nothing matches.")}>
                {found.map((d) => (
                  <tr key={d.address} className={asks(search, word("address", d.address)) ? "bg-hover" : ""}>
                    <Cell>
                      <button type="button" aria-pressed={asks(search, word("address", d.address))} className="block text-left hover:underline" title={[d.mac, d.interface].filter(Boolean).join(", ")} onClick={() => filter(toggle(search, word("address", d.address)))}>
                        {d.name && <span className="block font-medium">{d.name}</span>}
                        <span className={`block font-mono text-xs ${d.name ? "text-soft" : ""}`}>{d.address}</span>
                      </button>
                    </Cell>
                    <Cell sort={d.receiveBitsPerSecond} className={numbers}>{rate(d.receiveBitsPerSecond)}</Cell>
                    <Cell sort={d.sendBitsPerSecond} className={numbers}>{rate(d.sendBitsPerSecond)}</Cell>
                    <Cell sort={d.connections} className={numbers}>{d.connections.toLocaleString()}</Cell>
                  </tr>
                ))}
              </Table>
            </Panel>
          )}
          <Panel title="Connections" className="self-start [--rest:290px]">
            {list.error && (
              <div className="p-4">
                <Notice tone="bad">{list.error.message}</Notice>
              </div>
            )}
            <Table filtered head={[head("Device", "device"), head("From", "source"), head("To", "destination"), head("Port", "port"), head("Sent", "sent", true, false), head("Received", "received", true, false), head("State", "state"), ...(tags ? [head("Tag", "tag")] : []), ...(bandwidths ? [head("Bandwidth", "bandwidth")] : []), ""]} empty={list.isPending ? "Loading…" : "No connections match."}>
              {rows.map((c, i) => (
                <tr key={i}>
                  <Cell className="max-w-40 truncate">{c.deviceName ?? (c.own && <span className="text-soft">This firewall</span>)}</Cell>
                  <Cell className={addresses}>
                    <p className="min-w-38">{where(c.source, c.sourcePort)}</p>
                    {c.translatedSource && <p className="text-soft">as {c.translatedSource}</p>}
                  </Cell>
                  <Cell className={addresses}>
                    <p className="min-w-28">{c.destination}</p>
                    {c.translatedDestination && <p className="text-soft">to {c.translatedDestination}</p>}
                  </Cell>
                  <Cell className={numbers}>{[c.protocol, c.destinationPort].filter(Boolean).join(" ")}</Cell>
                  <Cell className={numbers}>{bytes(c.sentBytes)}</Cell>
                  <Cell className={numbers}>{bytes(c.receivedBytes)}</Cell>
                  <Cell>{c.fastPath ? <Tag tone="good">fast path</Tag> : c.state ? <Tag>{c.state.toLowerCase()}</Tag> : null}</Cell>
                  {tags && <Cell>{c.tag && <Tag mono>{c.tag}</Tag>}</Cell>}
                  {bandwidths && <Cell>{c.bandwidth && <Tag mono>{c.bandwidth}</Tag>}</Cell>}
                  <Cell>
                    <Link className="text-xs" to={logPage([word("source", c.source), word("destination", c.destination)].join(" "))}>
                      Log
                    </Link>
                  </Cell>
                </tr>
              ))}
            </Table>
            {list.data && list.data.total > list.data.connections.length && (
              <p className="border-t border-line px-4 py-2 text-xs text-soft">
                The first {list.data.connections.length} of {list.data.total.toLocaleString()} connections.{" "}
                {limit < 2000 && (
                  <button type="button" className="text-link hover:underline" onClick={() => setLimit(limit * 3)}>
                    Show more
                  </button>
                )}
              </p>
            )}
          </Panel>
        </div>
      </div>
    </>
  );
}

const outcomes: Record<string, { tone: "good" | "bad"; text: string }> = {
  allow: { tone: "good", text: "Allowed" },
  deny: { tone: "bad", text: "Dropped" },
  reject: { tone: "bad", text: "Refused" },
};

function WhichPolicy() {
  const draft = useDraft();
  const [item, setItem] = useState<Item>({ source: "", destination: "", protocol: "tcp", port: 443 });
  const test = useMutation({
    mutationFn: () =>
      take(
        client.POST("/tools/policy-test", {
          body: {
            source: String(item.source).trim(),
            destination: String(item.destination).trim(),
            protocol: item.protocol as "tcp" | "udp" | "icmp",
            port: item.protocol === "icmp" ? undefined : (item.port as number | undefined),
            app: String(item.app ?? "") || undefined,
            dscp: (item.dscp || undefined) as "ef" | undefined,
            draft: item.draft as boolean | undefined,
          },
        }),
      ),
  });
  const apps = appChoices(useApps().data, draft.data?.config).filter((a) => a.group !== "Whole categories");
  const fields: Field[] = [
    { key: "source", label: "From address", net: {}, placeholder: "192.168.1.10" },
    { key: "destination", label: "To address", net: {}, placeholder: "203.0.113.80" },
    { key: "protocol", label: "Protocol", type: "choice", options: choices("tcp", "udp", "icmp") },
    { key: "port", label: "To port", type: "number", show: (i) => i.protocol !== "icmp" },
    { key: "app", label: "App", type: "choice", none: "Not known", options: () => apps, help: "Leaves out policies that name apps while not known" },
    { key: "dscp", label: "Priority in the packets (DSCP)", type: "choice", none: "Not known", options: priorities, help: "Only for policies and tagging rules that ask for one" },
    { key: "draft", label: "Try it with the draft, before a commit", type: "check" },
  ];
  if (!draft.data) return null;
  const { config } = draft.data;
  const outcome = test.data && outcomes[test.data.action];
  return (
    <Panel title="Which policy decides?">
      <form
        className="space-y-5 p-5"
        onSubmit={(e) => {
          e.preventDefault();
          test.mutate();
        }}
      >
        <p className="text-sm text-soft">Shows what the firewall would do with a connection. Nothing is sent.</p>
        {fields
          .filter((f) => f.show?.(item) ?? true)
          .map((f) => (
            <Input key={f.key} field={f} item={item} config={config} onChange={(v) => setItem({ ...item, [f.key]: v })} />
          ))}
        <div className="flex justify-end">
          <Button look="main" type="submit" disabled={test.isPending || !item.source || !item.destination}>
            Check
          </Button>
        </div>
        {test.error && <Notice tone="bad">{test.error.message}</Notice>}
        {test.data && (
          <div role="status" className="border-t border-line pt-5">
            <p className="flex flex-wrap items-center gap-2">
              <Tag tone={outcome?.tone}>{outcome?.text ?? test.data.action}</Tag>
              {test.data.from && test.data.to && (
                <span className="text-sm text-soft">
                  {test.data.from} to {test.data.to}
                </span>
              )}
            </p>
            <p className="mt-3">{test.data.reason}</p>
            <ol className="mt-3 list-decimal space-y-1 pl-5 text-sm text-soft">
              {test.data.steps.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ol>
          </div>
        )}
      </form>
    </Panel>
  );
}

const shownLines = 500;

/** Records packets, passes on each part that arrives and returns when the recording ends. */
async function record(query: Item, signal: AbortSignal, each: (part: Uint8Array<ArrayBuffer>) => void) {
  const words = Object.entries(query).flatMap(([k, v]) => (v === undefined || v === "" ? [] : [[k, String(v).trim()]]));
  try {
    const answer = await fetch(`${base}/tools/capture?${new URLSearchParams(words)}`, { signal });
    if (!answer.ok || !answer.body) throw new Error((await answer.json().catch(() => null))?.message ?? `The firewall answered ${answer.status}`);
    const reader = answer.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      each(value);
    }
  } catch (e) {
    // What arrived before Stop is kept.
    if (!signal.aborted) throw e;
  }
}

function save(name: string, parts: Uint8Array<ArrayBuffer>[]) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob(parts, { type: "application/vnd.tcpdump.pcap" }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
}

function Capture() {
  const draft = useDraft();
  const [item, setItem] = useState<Item>({ interface: "", format: "text", seconds: 30, packets: 1000 });
  const [lines, setLines] = useState<string[]>([]);
  const [size, setSize] = useState(0);
  const stop = useRef<AbortController>(null);
  const run = useMutation({
    mutationFn: async () => {
      setLines([]);
      setSize(0);
      stop.current = new AbortController();
      const parts: Uint8Array<ArrayBuffer>[] = [];
      const decoder = new TextDecoder();
      let rest = "";
      await record(item, stop.current.signal, (part) => {
        setSize((n) => n + part.length);
        if (item.format === "pcap") return void parts.push(part);
        const all = (rest + decoder.decode(part, { stream: true })).split("\n");
        rest = all.pop() ?? "";
        setLines((old) => [...old, ...all].slice(-shownLines));
      });
      if (parts.length) save(`${item.interface}.pcap`, parts);
    },
  });
  const fields: Field[] = [
    { key: "interface", label: "Interface", type: "choice", options: names("interfaces") },
    {
      key: "format",
      label: "Result",
      type: "choice",
      options: () => [
        { value: "text", label: "Show one line per packet" },
        { value: "pcap", label: "File for Wireshark" },
      ],
    },
    { key: "address", label: "Only this address or network", net: {}, placeholder: "Any" },
    { key: "protocol", label: "Only this protocol", type: "choice", none: "Any", options: choices("tcp", "udp", "icmp", "arp") },
    { key: "port", label: "Only this port", type: "number", placeholder: "Any" },
    { key: "seconds", label: "Stop after (seconds)", type: "number" },
    { key: "packets", label: "Stop after (packets)", type: "number" },
  ];
  if (!draft.data) return null;
  const { config } = draft.data;
  return (
    <Panel title="Record packets">
      <form
        className="space-y-5 p-5"
        onSubmit={(e) => {
          e.preventDefault();
          run.mutate();
        }}
      >
        <p className="text-sm text-soft">Recording on a VLAN, bridge or PPPoE interface turns the fast path off meanwhile, so a busy line can be slower.</p>
        {fields.map((f) => (
          <Input key={f.key} field={f} item={item} config={config} disabled={run.isPending} onChange={(v) => setItem({ ...item, [f.key]: v })} />
        ))}
        <div className="flex items-center justify-end gap-4">
          {!run.isIdle && !run.error && <span className="text-sm text-soft">{size ? `${bytes(size)} received` : run.isPending ? "Waiting for packets…" : "No packets"}</span>}
          {run.isPending ? (
            <Button key="stop" onClick={() => stop.current?.abort()}>
              Stop
            </Button>
          ) : (
            <Button key="record" type="submit" disabled={!item.interface}>
              Record
            </Button>
          )}
        </div>
        {run.error && <Notice tone="bad">{run.error.message}</Notice>}
      </form>
      {lines.length > 0 && (
        <pre className="max-h-96 overflow-auto border-t border-line p-5 font-mono text-xs text-ink-2" tabIndex={0} aria-label="Packets">
          {lines.join("\n")}
        </pre>
      )}
    </Panel>
  );
}

export function Troubleshoot() {
  const { manage } = useRights();
  return (
  <>
    <PageHead title="Troubleshoot" about="Find out why something does not work." />
    <div className="grid items-start gap-5 xl:grid-cols-2">
      <WhichPolicy />
      {manage && <Capture />}
    </div>
  </>
  );
}
