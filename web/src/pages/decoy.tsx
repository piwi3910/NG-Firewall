import { Link } from "react-router";
import { inNetwork, parseIp } from "../addr";
import { type Config, useDraft } from "../api";
import { Feature, turn } from "../feature";
import type { Field } from "../form";
import { type Net, useNetworks } from "../networks";
import { ports } from "../objects";
import { Notice, PageHead } from "../ui";
import { Section } from "./system";
import { texts } from "../texts/decoy";

/** Another router gives the firewall its address there, so the network is not in the configuration. */
const behind = (c: Config) => c.interfaces.filter((i) => i.mode === "dhcp" && ["ethernet", "vlan", "bridge", "bond", "wifi"].includes(i.type));

const settings = (config: Config, networks: Net[]): Field[] => [
  {
    key: "addresses",
    label: "Decoy addresses",
    // Nobody can look around in a bridge without members, such as the one for apps.
    net: { free: true, only: "ipv4", from: (n) => n.interface !== undefined && !config.interfaces.some((i) => i.name === n.interface && i.type === "bridge" && !i.members?.length) },
    type: "list",
    placeholder: "192.168.1.250",
    help: texts.addresses,
    then: (v) => {
      const at = networks.find((n) => n.learned && (v as string[] | undefined)?.some((a) => inNetwork(n.range, parseIp(a))));
      return at ? { interface: at.interface } : {};
    },
  },
  {
    key: "interface",
    label: "Interface for routed subnets",
    type: "choice",
    none: "None",
    options: (c) => ports(c, behind(c)),
    show: () => behind(config).length > 0,
    help: texts.interface,
  },
];

export function Decoy() {
  const draft = useDraft();
  const { networks } = useNetworks();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const d = config.decoy;
  const reacts = config.quarantine?.enabled && config.quarantine.rules?.some((r) => !r.disabled && r.action !== "alert" && r.triggers.includes("decoy"));
  return (
    <>
      <PageHead title="Honeypot" about={texts.honeypot} />
      <Feature
        title="Honeypot decoys"
        part="decoy"
        value={d?.enabled ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: texts.off },
          { value: "on", label: "On", about: texts.on },
        ]}
        onChange={(c, v) => turn(c, "decoy", v === "on")}
      >
        {d?.enabled && !d.addresses?.length && <Notice tone="info">Add an address under Settings.</Notice>}
        <p className="text-sm text-soft">
          {reacts ? "A device that connects also goes into quarantine. " : "No quarantine rule acts on it. To change that, add a rule with the trigger decoy. "}
          <Link to="/quarantine" className="text-link">
            Open quarantine
          </Link>
        </p>
      </Feature>
      <Section part={{ key: "decoy", title: "Settings", fields: settings(config, networks) }} config={config} />
    </>
  );
}
