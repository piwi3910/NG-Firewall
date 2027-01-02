import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { client, type Config, take, useAction, useDraft, useRights } from "../api";
import { Feature, turn } from "../feature";
import type { Field } from "../form";
import { live as onFirewall, scope } from "../scope";
import { Button, bytes, Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { addressObjects } from "./collections";
import { Section } from "./system";
import { texts } from "../texts/behaviour";

const settings: Field[] = [
  {
    key: "checks",
    label: "Detectors",
    type: "list",
    only: true,
    options: () => [
      { value: "country", label: "country: connection to a new country" },
      { value: "volume", label: "volume: anomalous upload volume (exfiltration)" },
      { value: "scan", label: "scan: host sweep or port scan" },
    ],
    help: texts.checks,
  },
  { key: "learnDays", label: "Learning period (days)", type: "number", placeholder: "7", help: texts.learnDays },
  { key: "exceptions", label: "Exceptions", type: "list", only: true, options: addressObjects, help: texts.exceptions },
];

const kinds = { country: "New country", volume: "Upload volume", scan: "Host or port scan" };
const countryNames = new Intl.DisplayNames(["en"], { type: "region" });
const country = (code: string) => (/^[A-Z]{2}$/.test(code) ? (countryNames.of(code) ?? code) : code);

function Device({ name, device, address }: { name?: string; device: string; address: string; sort?: string }) {
  return (
    <Cell>
      {name && <p>{name}</p>}
      <p className={`font-mono ${name ? "text-xs text-soft" : ""}`}>{address === device ? device : `${address} ${device}`}</p>
    </Cell>
  );
}

function Live({ config }: { config: Config }) {
  const s = useQuery({ queryKey: ["behaviour"], queryFn: () => take(client.GET("/status/behaviour")), refetchInterval: 10000, enabled: onFirewall });
  const accept = useAction((id: string) => take(client.DELETE("/status/behaviour/findings/{id}", { params: { path: { id } } })));
  const relearn = useAction((device: string) => take(client.DELETE("/status/behaviour/devices/{device}", { params: { path: { device } } })));
  const cut = useAction((b: { address: string; text: string }) => take(client.POST("/status/quarantine", { body: b })));
  const { operate } = useRights();
  const error = s.error ?? accept.error ?? relearn.error ?? cut.error;
  if (error && !s.data) return <Notice tone="bad">{error.message}</Notice>;
  if (!s.data?.enabled) return null;
  const { devices, findings, learnDays } = s.data;
  const known = devices.filter((d) => d.known).length;
  return (
    <>
      {error && <Notice tone="bad">{error.message}</Notice>}
      <Panel title="Anomalies, last 30 days" className="mb-4">
        <Table sorts head={["Device", "Type", "Details", "Last seen", ""]} empty={known ? "Nothing unusual." : "Nothing unusual so far. The firewall is still learning your devices."}>
          {findings.map((f) => (
            <tr key={f.id}>
              <Device {...f} sort={f.name ?? f.address} />
              <Cell className="whitespace-nowrap">{kinds[f.check]}</Cell>
              <Cell>
                <p className="max-w-xl">{f.text}</p>
                {f.quarantined && <Tag tone="bad">in quarantine</Tag>}
              </Cell>
              <Cell sort={f.last} className="whitespace-nowrap">{when(f.last)}</Cell>
              <Cell className="w-0 py-1">
                {operate && (
                  <div className="flex justify-end gap-2">
                    {config.quarantine?.enabled && !f.quarantined && (
                      <Button disabled={cut.isPending} onClick={() => cut.mutate({ address: f.address, text: f.text.slice(0, 200) })}>
                        Quarantine
                      </Button>
                    )}
                    <Button className="whitespace-nowrap" disabled={accept.isPending} onClick={() => accept.mutate(f.id)}>
                      Mark as normal
                    </Button>
                  </div>
                )}
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
      <Panel title="Baselines" className="mb-4">
        <p className="border-b border-line px-4 py-3 text-sm text-soft">
          {known} of {devices.length} devices are known. The firewall learns the others until they were in use on {learnDays} days.
        </p>
        <Table sorts head={["Device", "State", "Peak upload per hour", "Peak upload per day", "Peak hosts contacted in 10 min", "Countries", ""]} empty="No device was seen yet.">
          {devices.map((d) => (
            <tr key={d.device}>
              <Device {...d} sort={d.name ?? d.address} />
              <Cell className="whitespace-nowrap">{d.known ? <Tag tone="good">learned</Tag> : `${Math.min(d.days, learnDays)} of ${learnDays} days`}</Cell>
              <Cell sort={d.hourBytes} className="whitespace-nowrap">{bytes(d.hourBytes)}</Cell>
              <Cell sort={d.dayBytes} className="whitespace-nowrap">{bytes(d.dayBytes)}</Cell>
              <Cell>{d.contacts}</Cell>
              <Cell>
                <p className="max-w-xs" title={d.countries.map(country).join(", ")}>
                  {d.countries.length > 4 ? `${d.countries.slice(0, 4).map(country).join(", ")} and ${d.countries.length - 4} more` : d.countries.map(country).join(", ") || "—"}
                </p>
              </Cell>
              <Cell className="w-0 py-1">
                {operate && (
                  <Button className="whitespace-nowrap" disabled={relearn.isPending} onClick={() => relearn.mutate(d.device)}>
                    Reset
                  </Button>
                )}
              </Cell>
            </tr>
          ))}
        </Table>
      </Panel>
    </>
  );
}

export function Behaviour() {
  const draft = useDraft();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const on = config.behaviour?.enabled;
  const reacts = config.quarantine?.enabled ? [...new Set((config.quarantine.rules ?? []).filter((r) => !r.disabled && r.action !== "alert").flatMap((r) => r.triggers))].filter((t) => t in kinds) : [];
  return (
    <>
      <PageHead title="Behaviour analytics" about={texts.behaviourAnalytics} />
      <Feature
        title="Anomaly detection"
        part="behaviour"
        value={on ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: texts.off },
          { value: "on", label: "On", about: texts.on },
        ]}
        onChange={(c, v) => turn(c, "behaviour", v === "on")}
      >
        {on && !config.reporting?.enabled && (
          <Notice tone="warn">
            This learns from the reports, and they are off, so it rests. <Link to="/reports">Turn reporting on</Link>
          </Notice>
        )}
        <p className="text-sm text-soft">
          {reacts.length ? `Quarantine rules act on: ${reacts.join(", ")}. ` : "No quarantine rule acts on it. To change that, add a rule with the trigger country, volume or scan. "}
          <Link to="/quarantine" className="text-link">
            Open quarantine
          </Link>
        </p>
      </Feature>
      {scope.kind !== "shared" && <Live config={config} />}
      <Section part={{ key: "behaviour", title: "Settings", fields: settings }} config={config} />
    </>
  );
}
