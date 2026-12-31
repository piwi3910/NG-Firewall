import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Pause, Play } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { client, type Event, take } from "../api";
import { Button, Cell, Notice, PageHead, Panel, Table, Tag } from "../ui";

const kinds = [
  { value: "", label: "Everything" },
  { value: "policy", label: "Decisions of policies" },
  { value: "ips", label: "Attack alerts" },
  { value: "malware", label: "Malware in downloads" },
  { value: "threat", label: "Blocked threats" },
  { value: "web", label: "Requests to published services" },
  { value: "system", label: "The firewall itself" },
] as const;

const tones = { allow: "good", deny: "bad", reject: "bad", alert: "warn", block: "bad" } as const;
const results = { decrypted: "decrypted", checked: "certificate checked", passed: "not decrypted", stopped: "stopped" };
const time = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: "short", timeStyle: "medium" });
const end = (address?: string, port?: number) => (address ? (port ? (address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`) : address) : "—");

function What({ e }: { e: Event }) {
  if (e.kind === "system")
    return (
      <>
        <span className="font-medium text-ink">{e.name ?? "Firewall"}</span>
        <p className="text-soft">{e.text}</p>
      </>
    );
  if (e.kind === "web")
    return (
      <>
        <p className="max-w-md break-words text-ink">{e.signature ?? "Suspicious request"}</p>
        <span className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
          {end(e.source)} <ArrowRight size={13} aria-label="to" className="text-soft" /> {e.service}
        </span>
        <p className="max-w-md text-xs break-words text-soft">
          {e.request}, <Link to="/web-firewall">details</Link>
        </p>
      </>
    );
  return (
    <>
      {e.signature && <p className="max-w-md break-words text-ink">{e.signature}</p>}
      <span className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
        {end(e.source, e.sourcePort)} <ArrowRight size={13} aria-label="to" className="text-soft" /> {end(e.destination, e.destinationPort)}
      </span>
      {(e.serverName || e.decryption) && (
        <p className="max-w-md text-xs break-words text-soft">
          {[e.serverName, e.decryption && results[e.decryption] + (e.decryptionReason ? ` because ${e.decryptionReason}` : "")].filter(Boolean).join(", ")}
        </p>
      )}
      {e.list && (
        <p className="text-xs text-soft">
          The {e.listed} is on the list {e.list}
        </p>
      )}
      {e.kind === "malware" && (
        <p className="max-w-md text-xs break-all text-soft">
          {e.url}
          {e.sizeBytes ? `, ${e.sizeBytes < 1e6 ? `${Math.ceil(e.sizeBytes / 1e3)} kB` : `${(e.sizeBytes / 1e6).toFixed(1)} MB`}` : ""}
        </p>
      )}
      {e.signature && e.signatureId && (
        <p className="text-xs text-soft">
          {[e.severity, e.category, `signature ${e.signatureId}`].filter(Boolean).join(", ")}
        </p>
      )}
    </>
  );
}

export function Log() {
  const [kind, setKind] = useState<(typeof kinds)[number]["value"]>("");
  const [search, setSearch] = useState("");
  const [live, setLive] = useState(true);
  const events = useQuery({
    queryKey: ["events", kind, search],
    queryFn: () => take(client.GET("/events", { params: { query: { kind: kind || undefined, search: search || undefined, limit: 200 } } })),
    refetchInterval: live ? 2000 : false,
    placeholderData: (old) => old,
  });
  return (
    <>
      <PageHead title="Log" about="What policies decided, and what intrusion prevention, malware scanning, threat blocking and the web firewall found, newest first. Policies only appear here when their log setting is on.">
        <Button onClick={() => setLive(!live)}>
          {live ? <Pause size={16} /> : <Play size={16} />} {live ? "Pause" : "Follow"}
        </Button>
      </PageHead>
      <div className="mb-4 flex flex-wrap gap-3">
        <select aria-label="Show" className="field w-auto max-md:w-full" value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
          {kinds.map((k) => (
            <option key={k.value} value={k.value}>
              {k.label}
            </option>
          ))}
        </select>
        <input aria-label="Search" type="search" className="field min-w-0 flex-1" maxLength={200} placeholder="Address, policy, app, port, signature or reference" value={search} onChange={(e) => setSearch(e.target.value)} />
      </div>
      {events.error && <Notice tone="bad">{events.error.message}</Notice>}
      <Panel>
        <Table head={["Time", "Result", "What", "Protocol", "App", "Policy", "Interfaces"]} empty={events.isPending ? "Loading…" : search || kind ? "Nothing matches." : "Nothing has been logged yet."}>
          {(events.data ?? []).map((e) => (
            <tr key={e.id}>
              <Cell className="whitespace-nowrap tabular-nums">{time(e.time)}</Cell>
              <Cell>{e.action ? <Tag tone={tones[e.action]}>{e.action}</Tag> : <Tag>system</Tag>}</Cell>
              <Cell>
                <What e={e} />
              </Cell>
              <Cell>{[e.protocol, e.application].filter(Boolean).join(", ")}</Cell>
              <Cell className="font-mono text-xs">{e.app ?? ""}</Cell>
              <Cell>{e.policy ?? (e.kind === "policy" ? <span className="text-soft">no policy matched</span> : "")}</Cell>
              <Cell className="font-mono text-xs whitespace-nowrap">{[e.in, e.out].filter(Boolean).join(" → ")}</Cell>
            </tr>
          ))}
        </Table>
      </Panel>
    </>
  );
}
