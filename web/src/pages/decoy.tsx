import { Link } from "react-router";
import { inNetwork, parseIp } from "../addr";
import { type Config, useDraft } from "../api";
import { Feature, turn } from "../feature";
import type { Field } from "../form";
import { type Net, useNetworks } from "../networks";
import { ports } from "../objects";
import { Notice, PageHead } from "../ui";
import { Section } from "./system";

/** Another router gives the firewall its address there, so the network is not in the configuration. */
const behind = (c: Config) => c.interfaces.filter((i) => i.mode === "dhcp" && ["ethernet", "vlan", "bridge", "bond", "wifi"].includes(i.type));

const settings = (config: Config, networks: Net[]): Field[] => [
  {
    key: "addresses",
    label: "Addresses of the decoys",
    // Nobody can look around in a bridge without members, such as the one for apps.
    net: { free: true, only: "ipv4", from: (n) => n.interface !== undefined && !config.interfaces.some((i) => i.name === n.interface && i.type === "bridge" && !i.members?.length) },
    type: "list",
    placeholder: "192.168.1.250",
    help: "Free IPv4 addresses on your networks, outside the DHCP range. One on each network is enough",
    then: (v) => {
      const at = networks.find((n) => n.learned && (v as string[] | undefined)?.some((a) => inNetwork(n.range, parseIp(a))));
      return at ? { interface: at.interface } : {};
    },
  },
  {
    key: "interface",
    label: "Interface behind another router",
    type: "choice",
    none: "Not needed",
    options: (c) => ports(c, behind(c)),
    show: () => behind(config).length > 0,
    help: "For addresses in a network where another router gives the firewall its own address. Choose ones that it gives to nobody else",
  },
];

export function Decoy() {
  const draft = useDraft();
  const { networks } = useNetworks();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const d = config.decoy;
  const reacts = config.quarantine?.enabled && config.quarantine.reasons?.includes("decoy");
  return (
    <>
      <PageHead title="Decoy" about="Also called a honeypot: an address nobody uses, where the firewall pretends to be a computer. Whoever connects to it looks for something to attack." />
      <Feature
        title="Catch who looks around"
        part="decoy"
        value={d?.enabled ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: "Nobody answers on unused addresses." },
          { value: "on", label: "On", about: "The firewall answers on the addresses below, and a connection to one raises an alert." },
        ]}
        onChange={(c, v) => turn(c, "decoy", v === "on")}
      >
        {d?.enabled && !d.addresses?.length && <Notice tone="info">Add an address under Settings.</Notice>}
        <p className="text-sm text-soft">
          {reacts ? "A device that connects also goes into quarantine. " : "A device that connects is not cut off. To change that, add decoy to what puts a device in quarantine. "}
          <Link to="/quarantine" className="text-link">
            Open quarantine
          </Link>
        </p>
        <p className="text-sm text-soft">Apps that search the network for devices connect too, so watch the alerts for some days first.</p>
      </Feature>
      <Section part={{ key: "decoy", title: "Settings", fields: settings(config, networks) }} config={config} />
    </>
  );
}
