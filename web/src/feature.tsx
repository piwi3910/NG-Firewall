import { useQuery } from "@tanstack/react-query";
import { type ReactNode, useId } from "react";
import { Link } from "react-router";
import { client, type Config, type ModuleState, take, useDraft, useEdit, useRights } from "./api";
import { type About, Help, plain } from "./help";
import { live as onFirewall } from "./scope";
import { Cell, Choice, Notice, Panel, Table, Tag } from "./ui";

export const moduleNames: Record<string, string> = { platform: "Kubernetes, which modules share", ips: "Intrusion prevention", antivirus: "Malware scanning", "dns-filter": "Nexora, which filters DNS", "ai-gateway": "Fast LLM Proxy, which answers for AI services", backup: "Velero, which makes backups" };
const tones = { off: "plain", starting: "warn", running: "good", fault: "bad" } as const;

export function State({ state, message }: { state: ModuleState; message?: string }) {
  return (
    <>
      <Tag tone={tones[state]}>{state}</Tag>
      {message && <p className={`mt-1 max-w-xs text-xs break-words ${state === "fault" ? "text-bad" : "text-soft"}`}>{message}</p>}
    </>
  );
}

/** How far the modules are that a feature needs. */
function Progress({ modules }: { modules: string[] }) {
  const all = useQuery({ queryKey: ["modules"], queryFn: () => take(client.GET("/status/modules")), refetchInterval: 5000 });
  const rows = (all.data ?? []).filter((m) => modules.includes(m.name));
  if (all.error) return <Notice tone="bad">{all.error.message}</Notice>;
  return (
    <div role="status" className="space-y-2 text-sm">
      <ul className="flex flex-wrap gap-x-8 gap-y-2">
        {rows.map((m) => (
          <li key={m.name} className="flex flex-wrap items-baseline gap-x-2">
            {moduleNames[m.name] ?? m.name} <State state={m.state} message={m.state === "running" ? undefined : m.message} />
          </li>
        ))}
      </ul>
      {rows.some((m) => m.state === "starting") && <p className="text-soft">Starting usually takes one to two minutes. This line follows it.</p>}
    </div>
  );
}

export type Mode<T extends string> = { value: T; label: string; about: About; /** Shown as recommended. */ advised?: boolean };

/**
 * The switch of a feature, at the top of its page: one card for each choice, with
 * what it does. Below it stands whether the choice waits for a commit, and how
 * far the modules are that it needs. children is what to do next. The title of the
 * page stands right above, so its own title is only for screen readers.
 */
export function Feature<T extends string>({ title, part, choice = part, value, modes, modules = [], onChange, children }: {
  title: string;
  /** The part of the configuration, or of a policy, that holds the choice. */
  part: string;
  /** The property of a policy with the choice, when it has another name. */
  choice?: string;
  value: T | "off";
  modes: Mode<T | "off">[];
  modules?: string[];
  onChange: (c: Config, value: T | "off") => void;
  children?: ReactNode;
}) {
  const name = useId();
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const waits = draft.data?.changes.some((c) => c.path[0] === part || (c.path[0] === "policies" && c.path[2] === choice));
  return (
    <Panel title={title} hush className="mb-4">
      <div className="space-y-3 px-4 py-3">
        {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
        <div role="radiogroup" aria-label={title} className={`grid gap-3 ${modes.length > 2 ? "lg:grid-cols-3" : "sm:grid-cols-2"}`}>
          {modes.map((m) => (
            <div key={m.value} className={`flex items-center gap-2 rounded-lg border pr-3 has-[input:focus-visible]:outline-2 ${m.value === value ? "border-accent bg-hover" : "border-line"}`}>
            <label className={`flex min-w-0 flex-1 items-center gap-3 py-2.5 pl-3 ${operate ? "cursor-pointer" : ""}`}>
              <input type="radio" name={name} className="size-4 shrink-0 accent-accent" aria-describedby={`${name}-${m.value}`} checked={m.value === value} disabled={!operate || edit.isPending} onChange={() => edit.mutate((c) => onChange(c, m.value))} />
              <span className="min-w-0">
                <span className="flex flex-wrap items-center gap-2 font-medium">
                  {m.label} {m.advised && <Tag tone="good">start with this</Tag>}
                </span>
                <span id={`${name}-${m.value}`} className="sr-only">{plain(m.about)}</span>
              </span>
            </label>
            <Help title={m.label} about={m.about} />
            </div>
          ))}
        </div>
        {waits && <Notice tone="info">This is only in the draft so far. Commit it with the button at the top of the page.</Notice>}
        {onFirewall && !waits && value !== "off" && modules.length > 0 && <Progress modules={modules} />}
        {children}
      </div>
    </Panel>
  );
}

/** Turns a part of the configuration on or off and keeps its settings. */
export const turn = (c: Config, part: "ips" | "antivirus" | "dnsFilter" | "threatBlocking" | "quarantine" | "decoy" | "behaviour" | "blockAttackers" | "bastion" | "portal" | "radius" | "guestAccess" | "assistant" | "decryption" | "reporting" | "aiGateway" | "proxy", on: boolean) => void Object.assign(c, { [part]: { ...c[part], enabled: on } });

type Policy = Config["policies"][number];

/** Policies whose traffic goes through the firewall, so that a feature can look at it. */
export const passing = (c: Config) => c.policies.filter((p) => p.action === "allow" && p.to !== "firewall" && !p.sendTo?.pool && !p.sendTo?.reverseProxy);

/** The policies that a feature can apply to, each with its own choice. */
export function PolicyModes<T extends string>({ title, about, value, modes, onChange }: {
  title: string;
  /** What the title and the choices do not say. */
  about?: About;
  value: (p: Policy) => T;
  modes: { value: T; label: string }[];
  onChange: (p: Policy, value: T, c: Config) => void;
}) {
  const draft = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const policies = draft.data ? passing(draft.data.config) : [];
  return (
    <Panel title={title} about={about} className="mb-4">
      {edit.error && <Notice tone="bad">{edit.error.message}</Notice>}
      {policies.length === 0 ? (
        <p className="px-4 py-3 text-center text-sm text-soft">
          No policy lets traffic through yet. <Link to="/policies">Add one</Link> first.
        </p>
      ) : (
        <Table head={["Policy", "Traffic", ""]} empty="">
          {policies.map((p) => (
            <tr key={p.name} className={p.disabled ? "opacity-55" : ""}>
              <Cell>
                <span className="font-medium">{p.name}</span>
                {p.description && <p className="text-xs text-soft">{p.description}</p>}
              </Cell>
              <Cell className="whitespace-nowrap">{`${p.from} → ${p.to || "its server"}`}</Cell>
              <Cell className="w-0">
                <Choice
                  label={`${title}: ${p.name}`}
                  value={value(p)}
                  options={modes}
                  disabled={!operate || edit.isPending}
                  onChange={(v) =>
                    edit.mutate((c) => {
                      const found = c.policies.find((x) => x.name === p.name);
                      if (found) onChange(found, v, c);
                    })
                  }
                />
              </Cell>
            </tr>
          ))}
        </Table>
      )}
    </Panel>
  );
}
