import { ChevronDown } from "lucide-react";
import { type InputHTMLAttributes, useRef, useState } from "react";
import { formatIp, hostPart, inNetwork, parseIp, usable, withHost } from "./addr";
import type { Config } from "./api";
import type { Option } from "./making";
import { type Net, networkName, usersOf, useWords, type Wants } from "./networks";
import { Suggest } from "./picker";

/**
 * An input for an address. Where the network is known, its part of the address
 * stands before the input, and only the rest is typed. A whole address or a
 * name can be typed or pasted too.
 */
export function AddressInput({ wants, networks, bound, options, value, onChange, config, placeholder, name, ...rest }: Omit<InputHTMLAttributes<HTMLInputElement>, "value" | "onChange"> & {
  id: string;
  wants: Wants;
  /** Those the address can be in. */
  networks: Net[];
  /** It must be in one of them. */
  bound: boolean;
  options: Option[];
  value: string;
  onChange: (v: string) => void;
  config: Config;
  /** What is edited, which may keep its own address. */
  name?: string;
}) {
  const [chosen, setChosen] = useState<string>();
  const [typed, setTyped] = useState("");
  const first = useRef(value);
  const holds = (n: Net) => inNetwork(n.range, parseIp(value));
  const picked = networks.find((n) => n.prefix === chosen);
  // What is typed stays in the network that was chosen for it, also when it does not fit.
  const kept = picked && (value === "" || withHost(picked.range, typed) === value || hostPart(picked.range, value) !== undefined) ? picked : undefined;
  const net = chosen === "" ? undefined : (kept ?? networks.find(holds) ?? (bound && value === "" ? networks[0] : undefined));
  const text = !net ? value : typed && typed !== value && withHost(net.range, typed) === value ? typed : (hostPart(net.range, value) ?? value);
  const whole = net !== undefined && text === value && value !== "" && hostPart(net.range, value) === undefined; // a name or an address of another network
  const shown = whole ? undefined : net;
  const menu = networks.length > 1 || (!bound && networks.length > 0);
  const type = (t: string) => {
    setTyped(t);
    if (shown) setChosen(shown.prefix);
    onChange(shown ? withHost(shown.range, t) : t);
  };
  const choose = (prefix: string) => {
    const to = networks.find((n) => n.prefix === prefix);
    setChosen(prefix);
    if (!to) return;
    // The same last digits in the other network, if that makes sense there.
    const next = shown && shown.range.six === to.range.six && shown.range.bits === to.range.bits ? withHost(to.range, text) : "";
    setTyped("");
    onChange(next);
  };
  // In a network, searching is about the digits that are typed.
  const entries = shown ? options.map((o) => ({ ...o, find: `${hostPart(shown.range, o.value) ?? o.value} ${(o.label ?? "").split("  ")[1] ?? o.label ?? ""}` })) : options;
  return (
    <>
      <div data-box className={networks.length ? "field-several flex-nowrap! gap-0!" : undefined} data-invalid={rest["aria-invalid"] || undefined}>
        {menu ? (
          <span className="relative flex shrink-0 items-center gap-1 self-stretch rounded-sm pl-1.5 font-mono text-sm text-soft focus-within:bg-hover focus-within:text-ink hover:text-ink">
            {shown?.range.fixed ?? <span className="sr-only">Any</span>}
            <ChevronDown size={14} aria-hidden />
            <select aria-label="Network" title="Choose the network" disabled={rest.disabled} className="absolute inset-0 w-full cursor-pointer opacity-0" value={shown?.prefix ?? ""} onChange={(e) => choose(e.target.value)}>
              <option value="">{wants.free ? "Type the whole address" : "Any address or name"}</option>
              {networks.map((n) => (
                <option key={`${n.prefix} ${n.interface}`} value={n.prefix}>
                  {n.prefix} {networkName(n)}
                </option>
              ))}
            </select>
          </span>
        ) : (
          shown && <span className="shrink-0 pl-1.5 font-mono text-sm text-soft">{shown.range.fixed}</span>
        )}
        <Suggest {...rest} className={shown ? "field pl-0.5! font-mono text-sm!" : "field"} options={entries} value={text} placeholder={shown ? "" : placeholder} onText={type} onPick={(v) => {
          setTyped("");
          onChange(v);
        }} />
      </div>
      <Word wants={wants} networks={networks} bound={bound} net={shown} value={value} unchanged={value === first.current} config={config} name={name} />
    </>
  );
}

/** Says what the firewall knows about the address, or which ones are possible. */
function Word({ wants, networks, bound, net, value, unchanged, config, name }: { wants: Wants; networks: Net[]; bound: boolean; net?: Net; value: string; unchanged: boolean; config: Config; name?: string }) {
  const note = (text: string, warn = false) => <p className={`mt-1.5 text-xs break-words ${warn ? "text-warn" : "text-soft"}`}>{text}</p>;
  if (!networks.length) return null;
  const ip = parseIp(value);
  const reach = (n: Net) => `${formatIp({ six: false, n: n.range.first + 1n })} to ${formatIp({ six: false, n: n.range.last - 1n })}`;
  if (!ip) {
    const planned = config.allocations?.find((a) => a.name === value)?.address ?? config.subnets?.find((s) => s.name === value)?.prefix;
    if (planned) return note(`${planned} in the address plan`);
    // For the usual size, the digits in front say it all.
    return net && !net.range.six && net.range.bits % 8 !== 0 && net.range.bits < 31 ? note(reach(net)) : null;
  }
  const around = networks.find((n) => inNetwork(n.range, ip));
  if (!around) return bound ? note(`Not in ${networks.map((n) => n.prefix).join(" or ")}`, true) : null;
  if (!usable(around.range, ip)) return note("No device can have this address, because the network itself uses it", true);
  const users = usersOf(around, value).filter((u) => !(name && u.name === name));
  if (wants.end) {
    const own = users.find((u) => u.kind === "interface" || u.kind === "gateway");
    return own ? note("This is the address of the firewall", true) : null;
  }
  if (!users.length) return null;
  const words = [...new Set(users.map(useWords))].join(", ");
  if (!wants.free) return note(words);
  return unchanged ? null : note(`In use: ${words}`, true);
}
