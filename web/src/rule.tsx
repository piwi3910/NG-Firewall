import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { client, type Config, type Event, take, useAction, useDraft } from "./api";
import { Select } from "./picker";
import { Button, Choice, Dialog, Notice } from "./ui";

/** Traffic that somebody saw, from which a policy can be made. */
export type Seen = {
  action?: "allow" | "block";
  from?: string;
  to?: string;
  /** Others connect to the device. */
  incoming?: boolean;
  device?: string;
  deviceName?: string;
  user?: string;
  site?: string;
  app?: string;
  appName?: string;
  port?: string;
  address?: string;
  /** Everyone who connected to the honeypot lately, instead of a device. */
  honeypot?: boolean;
  /** Finds it in the reports, to fill in what is missing here. */
  search?: string;
};

/** What an event of the log says about its traffic, or nothing if no policy can decide about it. */
export function seenIn(e: Event, config?: Config): Seen | undefined {
  if (e.kind === "system" || e.kind === "web" || !e.source || !e.destination) return undefined;
  const zone = (i?: string) => config?.zones.find((z) => i && z.interfaces.includes(i))?.name;
  const [from, to] = [e.from ?? zone(e.in), e.to ?? zone(e.out)];
  // Without a zone where it leaves, it was for the firewall itself.
  if (!from || !to || e.direction === "firewall") return undefined;
  const incoming = e.direction === "in";
  const port = e.destinationPort && (e.protocol === "tcp" || e.protocol === "udp") ? `${e.protocol} ${e.destinationPort}` : undefined;
  return {
    from, to, incoming, port,
    device: e.device ?? (incoming ? e.destination : e.source), deviceName: e.deviceName, user: incoming ? undefined : e.user,
    site: e.site ?? e.serverName, app: e.app === "unknown" ? undefined : e.app, address: incoming ? e.source : e.destination,
  };
}

type What = "site" | "app" | "port" | "address";

/** Makes a policy from traffic: at once, or in the draft to change it first. */
export function RuleDialog({ seen, onClose }: { seen: Seen; onClose: () => void }) {
  const go = useNavigate();
  const config = useDraft().data?.config;
  const [action, setAction] = useState(seen.action ?? "block");
  const [site, setSite] = useState(seen.site ?? "");
  const kinds = ([
    ["site", "Website", seen.site],
    ["app", "App", seen.app && (seen.appName ?? seen.app)],
    ["port", "Port", seen.port],
    ["address", seen.incoming ? "Sender" : "Address", seen.address],
  ] as const).filter((k) => k[2]);
  const [what, setWhat] = useState<What | "">(kinds[0]?.[0] ?? "");
  const [who, setWho] = useState(seen.honeypot ? "honeypot" : seen.device ? "device" : seen.user ? "user" : "");
  const [zones, setZones] = useState<{ from?: string; to?: string }>({});
  // A row of a report does not say which zones and devices it is about.
  const more = useQuery({
    queryKey: ["reports", "rule", seen.search],
    queryFn: () => take(client.GET("/reports/traffic", { params: { query: { range: "month", by: ["from", "to", "device"], search: seen.search, limit: 50 } } })),
    enabled: !!seen.search,
    staleTime: 60_000,
  });
  const list = (by: string) => more.data?.lists.find((l) => l.by === by)?.rows.filter((r) => r.key && r.key !== "*") ?? [];
  const from = zones.from ?? seen.from ?? list("from")[0]?.key ?? "";
  const to = zones.to ?? seen.to ?? list("to")[0]?.key ?? "";
  const make = useAction((apply: boolean) => {
    const device = who === "device" ? seen.device : who.startsWith("=") ? who.slice(1) : undefined;
    return take(
      client.POST("/policies/from-traffic", {
        body: {
          action, from, to, apply, incoming: seen.incoming || undefined, device, honeypot: who === "honeypot" || undefined, user: who === "user" ? seen.user : undefined,
          ...(what && { [what]: what === "site" ? site.trim() : seen[what] }),
        },
      }),
    );
  });
  const open = (policy: string) => `/policies?${new URLSearchParams({ open: `policies:${policy}` })}`;
  const done = make.data;
  if (done)
    return (
      <Dialog title={action === "block" ? "Blocked" : "Allowed"} onClose={onClose}>
        <div className="space-y-4">
          <Notice tone="good">
            {done.made ? `The policy ${done.policy} is in force now.` : `This is in the policy ${done.policy}, which is in force now.`}
            {!!done.ended && ` ${done.ended === 1 ? "One open connection was" : `${done.ended} open connections were`} ended.`}
          </Notice>
          {done.note && <Notice tone="warn">{done.note}</Notice>}
          <p className="text-sm text-soft">Only this rule was committed. Your draft is unchanged.</p>
          <div className="flex justify-end gap-2">
            <Link to={open(done.policy)} className="az-btn az-btn--secondary" onClick={onClose}>
              Open the policy
            </Link>
            <Button look="main" onClick={onClose}>
              Done
            </Button>
          </div>
        </div>
      </Dialog>
    );
  const zone = (label: string, value: string, set: (v: string) => void, all: string[]) => (
    <label className="block min-w-0 text-sm">
      <span className="mb-1.5 block font-medium">{label}</span>
      <Select value={value} onChange={set} options={[...new Set([value, ...all])].filter(Boolean).map((z) => ({ value: z }))} />
    </label>
  );
  const names = config?.zones.map((z) => z.name) ?? [];
  const ready = !!from && !!to && (!!what || !!who) && (what !== "site" || !!site.trim());
  return (
    <Dialog title="Rule for this traffic" onClose={onClose}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          make.mutate(true);
        }}
      >
        {make.error && <Notice tone="bad">{make.error.message}</Notice>}
        <Choice label="Action" value={action} options={[{ value: "block", label: "Block" }, { value: "allow", label: "Allow" }]} onChange={setAction} />
        {kinds.length > 0 && (
          <fieldset className="space-y-2 text-sm">
            <legend className="mb-1.5 font-medium">Destination</legend>
            {kinds.map(([k, label, value]) => (
              <label key={k} className="flex items-center gap-2.5">
                <input type="radio" name="what" className="size-4 shrink-0 accent-accent" checked={what === k} onChange={() => setWhat(k)} />
                <span className="w-20 shrink-0 text-soft">{label}</span>
                {k === "site" && what === k ? (
                  <input aria-label="Domain and subdomains" className="field min-w-0 flex-1" value={site} onChange={(e) => setSite(e.target.value)} />
                ) : (
                  <span className="min-w-0 truncate">{value}</span>
                )}
              </label>
            ))}
            {(seen.device || seen.user) && (
              <label className="flex items-center gap-2.5">
                <input type="radio" name="what" className="size-4 shrink-0 accent-accent" checked={what === ""} onChange={() => setWhat("")} />
                Any
              </label>
            )}
          </fieldset>
        )}
        <label className="block text-sm">
          <span className="mb-1.5 block font-medium">{seen.incoming ? "Destination" : "Source"}</span>
          <Select
            value={who}
            onChange={setWho}
            options={[
              ...(seen.honeypot ? [{ value: "honeypot", label: "All honeypot senders (address object that updates itself)" }] : []),
              ...(seen.device ? [{ value: "device", label: `Only ${seen.deviceName ? `${seen.deviceName} (${seen.device})` : seen.device}` }] : []),
              ...(seen.user ? [{ value: "user", label: `All devices of ${seen.user}` }] : []),
              { value: "", label: `Everyone in ${(seen.incoming ? to : from) || "the zone"}` },
              ...(seen.device || seen.honeypot ? [] : list("device").map((d) => ({ value: `=${d.key}`, label: `Only ${d.label ? `${d.label} (${d.key})` : d.key}` }))),
            ]}
          />
        </label>
        <div className="grid grid-cols-2 gap-3">
          {zone("From", from, (v) => setZones({ ...zones, from: v }), names)}
          {zone("To", to, (v) => setZones({ ...zones, to: v }), names)}
        </div>
        <p className="text-sm text-soft">Commits only this rule. Your draft is unchanged.{action === "block" && " Open connections end."}</p>
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button disabled={!ready || make.isPending} onClick={() => make.mutate(false, { onSuccess: (r) => (onClose(), void go(open(r.policy))) })}>
            Edit before applying
          </Button>
          <Button type="submit" look={action === "block" ? "danger" : "main"} disabled={!ready || make.isPending}>
            {action === "block" ? "Block now" : "Allow now"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

