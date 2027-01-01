import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { client, type Config, take, useDraft } from "../api";
import { Feature, type Mode, passing, PolicyModes, turn } from "../feature";
import type { Field } from "../form";
import { LogLink } from "../logs";
import { live as onFirewall } from "../scope";
import { Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { Section } from "./system";

const settings: Field[] = [
  {
    key: "onFailure",
    label: "While the scanner starts or is down",
    type: "choice",
    none: "Let files pass without a scan",
    options: () => [{ value: "deny", label: "Stop all files and pages" }],
    help: "With the second choice, the policies that scan open no web page during that time",
  },
  { key: "maxSize", label: "Largest file to scan (MB)", type: "number", placeholder: "100", help: "Larger files pass without a scan" },
  { key: "exceptHosts", label: "Sites that are not scanned", type: "list", placeholder: "example.com", help: "Includes every name below it" },
  { key: "ports", label: "Ports without encryption", type: "list", placeholder: "80", help: "Empty means 80 and 8080. Ports with encryption are set under SSL inspection" },
];

type Scan = "off" | "detect" | "block";

const modes: Mode<Scan>[] = [
  { value: "off", label: "Off", about: "Files pass without a scan. Uses no memory." },
  { value: "detect", label: "Detect only", about: "Writes malware to the log and lets it through." },
  { value: "block", label: "Detect and stop", advised: true, about: "Malware does not arrive. The browser shows why, or the download fails." },
];

/** Every policy that scans follows the choice. The first time, those are all that let traffic through. */
function choose(c: Config, mode: Scan) {
  turn(c, "antivirus", mode !== "off");
  if (mode === "off") return;
  const all = passing(c);
  const chosen = all.filter((p) => p.antivirus);
  for (const p of chosen.length ? chosen : all.filter((p) => !p.disabled)) p.antivirus = mode;
}

export function Antivirus() {
  const draft = useDraft();
  const live = useQuery({ queryKey: ["antivirus"], queryFn: () => take(client.GET("/status/antivirus")), refetchInterval: 5000, enabled: onFirewall });
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const s = live.data;
  const used = passing(config).filter((p) => p.antivirus && !p.disabled);
  const mode: Scan = !config.antivirus?.enabled ? "off" : used.some((p) => p.antivirus === "block") ? "block" : "detect";
  const closed = used.filter((p) => p.tls !== "open" || !config.decryption?.enabled);
  const count = (n?: number) => (s?.active ? (n ?? 0).toLocaleString() : "—");
  return (
    <>
      <PageHead title="Malware scanning" about="Also called antivirus or gateway antivirus. ClamAV looks for viruses and other malware in what devices download, before it reaches them." />
      <Feature title="Scan downloads" part="antivirus" value={mode} modes={modes} modules={["platform", "antivirus"]} onChange={choose}>
        {mode === "off" ? (
          <p className="text-sm text-soft">
            On, it needs 1 to 2 GB of memory, and Kubernetes about 550 MB for all modules together. After the commit it first downloads its signatures, which are some hundred MB. Files pass meanwhile.
          </p>
        ) : used.length === 0 ? (
          <Notice tone="warn">Nothing is scanned yet. Choose the policies below.</Notice>
        ) : closed.length > 0 ? (
          <Notice tone="warn">
            <span>
              {closed.length === used.length ? "Only downloads without encryption are scanned, and those are few." : `Of these policies, only downloads without encryption are scanned: ${closed.map((p) => p.name).join(", ")}.`} For the others, choose Open connections under{" "}
              <Link to="/decryption">SSL inspection</Link>. Each device must then trust the certificate of this firewall.
            </span>
          </Notice>
        ) : (
          <p className="text-sm text-soft">
            What it finds is in the <LogLink>log</LogLink>.
          </p>
        )}
      </Feature>
      {mode !== "off" && (
        <PolicyModes
          title="Traffic to scan"
          about="Each policy has its own choice. It is the same setting as in the policy itself."
          value={(p) => p.antivirus ?? "none"}
          modes={[
            { value: "none", label: "Do not scan" },
            { value: "detect", label: "Detect" },
            { value: "block", label: "Stop" },
          ]}
          onChange={(p, v) => {
            if (v === "none") delete p.antivirus;
            else p.antivirus = v;
          }}
        />
      )}
      {onFirewall && (mode !== "off" || s?.active) && (
        <Panel title="Now" className="mb-6">
          <Table head={["Scanner", "Signatures from", "Files scanned", "With malware", "Stopped", "Too large or excepted", "Without a verdict"]} empty="">
            {[
              <tr key="now">
                <Cell>
                  <Tag tone={s?.ready ? "good" : s?.active ? "warn" : "plain"}>{s?.ready ? `ClamAV ${s.version ?? ""}` : s?.active ? "not ready" : "not running"}</Tag>
                </Cell>
                <Cell>{s?.signaturesFrom ? when(s.signaturesFrom) : "—"}</Cell>
                {[s?.scanned, s?.found, s?.stopped, s?.skipped, s?.failed].map((n, i) => (
                  <Cell key={i} className="tabular-nums">
                    {count(n)}
                  </Cell>
                ))}
              </tr>,
            ]}
          </Table>
        </Panel>
      )}
      <Section part={{ key: "antivirus", title: "Settings", fields: settings }} config={config} />
    </>
  );
}
