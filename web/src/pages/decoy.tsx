import { Link } from "react-router";
import { useDraft } from "../api";
import { Feature, turn } from "../feature";
import type { Field } from "../form";
import { Notice, PageHead } from "../ui";
import { Section } from "./system";

const settings: Field[] = [
  { key: "addresses", label: "Addresses of the decoys", net: { free: true, only: "ipv4" }, type: "list", placeholder: "192.168.1.250", help: "Free IPv4 addresses on your networks, outside the DHCP range. One on each network is enough" },
];

export function Decoy() {
  const draft = useDraft();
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
      <Section part={{ key: "decoy", title: "Settings", fields: settings }} config={config} />
    </>
  );
}
