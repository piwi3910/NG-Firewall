import { useMutation } from "@tanstack/react-query";
import { useId, useRef, useState } from "react";
import { base, client, take, useDraft, useRights } from "../api";
import { choices, type Field, Input, type Item } from "../form";
import { Lines } from "../lines";
import { Button, bytes, Notice, PageHead, Panel, Tag } from "../ui";
import { appChoices, useApps } from "./apps";
import { names, priorities } from "./collections";
import { texts } from "../texts/tools";

const outcomes: Record<string, { tone: "good" | "bad"; text: string }> = {
  allow: { tone: "good", text: "Allowed" },
  deny: { tone: "bad", text: "Dropped" },
  reject: { tone: "bad", text: "Rejected" },
};

function WhichPolicy() {
  const form = useId();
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
    { key: "source", label: "Source address", help: texts.source, net: {}, placeholder: "192.168.1.10" },
    { key: "destination", label: "Destination address", help: texts.destination, net: {}, placeholder: "203.0.113.80" },
    { key: "protocol", label: "Protocol", help: texts.protocol, type: "choice", options: choices("tcp", "udp", "icmp") },
    { key: "port", label: "Destination port", help: texts.port, type: "number", show: (i) => i.protocol !== "icmp" },
    { key: "app", label: "App", type: "choice", none: "Unknown", options: () => apps, help: texts.app },
    { key: "dscp", label: "DSCP", type: "choice", none: "Unknown", options: priorities, help: texts.dscp },
    { key: "draft", label: "Use the candidate configuration (draft)", help: texts.draft, type: "check" },
  ];
  if (!draft.data) return null;
  const { config } = draft.data;
  const outcome = test.data && outcomes[test.data.action];
  return (
    <Panel
      title="Policy lookup"
      about={texts.policyLookup}
      actions={
        <Button look="main" type="submit" form={form} disabled={test.isPending || !item.source || !item.destination}>
          Check
        </Button>
      }
    >
      <form
        id={form}
        className="@container space-y-3 px-4 py-3"
        onSubmit={(e) => {
          e.preventDefault();
          test.mutate();
        }}
      >
        <Lines fields={fields.filter((f) => f.show?.(item) ?? true)}>
          {(f) => <Input key={f.key} field={f} item={item} config={config} onChange={(v) => setItem({ ...item, [f.key]: v })} />}
        </Lines>
        {test.error && <Notice tone="bad">{test.error.message}</Notice>}
        {test.data && (
          <div role="status" className="border-t border-line pt-4">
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
  const form = useId();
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
    { key: "interface", label: "Interface", help: texts.interface, type: "choice", options: names("interfaces") },
    {
      key: "format",
      label: "Result", help: texts.format,
      type: "choice",
      options: () => [
        { value: "text", label: "Packet summary" },
        { value: "pcap", label: "PCAP file" },
      ],
    },
    { key: "address", label: "Host or network filter", help: texts.address, net: {}, placeholder: "Any" },
    { key: "protocol", label: "Protocol filter", help: texts.protocol2, type: "choice", none: "Any", options: choices("tcp", "udp", "icmp", "arp") },
    { key: "port", label: "Port filter", help: texts.port2, type: "number", placeholder: "Any" },
    { key: "seconds", label: "Duration limit (seconds)", help: texts.seconds, type: "number" },
    { key: "packets", label: "Packet limit", help: texts.packets, type: "number" },
  ];
  if (!draft.data) return null;
  const { config } = draft.data;
  return (
    <Panel
      title="Packet capture"
      about={texts.packetCapture}
      actions={
        <>
          {!run.isIdle && !run.error && <span className="text-sm text-soft">{size ? `${bytes(size)} received` : run.isPending ? "Waiting for packets…" : "No packets"}</span>}
          {run.isPending ? (
            <Button key="stop" onClick={() => stop.current?.abort()}>
              Stop
            </Button>
          ) : (
            <Button key="record" type="submit" form={form} disabled={!item.interface}>
              Start capture
            </Button>
          )}
        </>
      }
    >
      <form
        id={form}
        className="@container space-y-3 px-4 py-3"
        onSubmit={(e) => {
          e.preventDefault();
          run.mutate();
        }}
      >
        <Lines fields={fields}>
          {(f) => <Input key={f.key} field={f} item={item} config={config} disabled={run.isPending} onChange={(v) => setItem({ ...item, [f.key]: v })} />}
        </Lines>
        {run.error && <Notice tone="bad">{run.error.message}</Notice>}
      </form>
      {lines.length > 0 && (
        <pre className="max-h-96 overflow-auto border-t border-line p-4 font-mono text-xs text-ink-2" tabIndex={0} aria-label="Packets">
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
    <PageHead title="Troubleshoot" />
    <div className="space-y-4">
      <WhichPolicy />
      {manage && <Capture />}
    </div>
  </>
  );
}
