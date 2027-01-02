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
    label: "When the scanner is unavailable",
    type: "choice",
    none: "Fail open: pass files unscanned",
    options: () => [{ value: "deny", label: "Fail closed: block files and pages" }],
    help: "With the second choice, the policies that scan open no web page during that time",
  },
  { key: "maxSize", label: "Maximum file size (MB)", type: "number", placeholder: "100", help: "Larger files pass without a scan" },
  { key: "exceptHosts", label: "Scan exceptions (domains)", type: "list", placeholder: "example.com", help: "Includes every name below it" },
  { key: "ports", label: "HTTP ports", type: "list", placeholder: "80", help: "Empty means 80 and 8080. Ports with encryption are set under SSL inspection" },
];

type Scan = "off" | "detect" | "block";

const modes: Mode<Scan>[] = [
  { value: "off", label: "Off", about: "Files pass without a scan. Uses no memory." },
  { value: "detect", label: "Detect", about: "Writes malware to the log and lets it through." },
  { value: "block", label: "Block", advised: true, about: "Malware does not arrive. The browser shows why, or the download fails." },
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
      <PageHead title="Malware scanning" about="Antivirus for downloads, with ClamAV." />
      <Feature title="Mode" part="antivirus" value={mode} modes={modes} modules={["platform", "antivirus"]} onChange={choose}>
        {mode === "off" ? (
          <p className="text-sm text-soft">
            Needs 1 to 2 GB of memory, and Kubernetes about 550 MB for all modules together. Files pass while it downloads its signatures.
          </p>
        ) : used.length === 0 ? (
          <Notice tone="warn">No policy uses malware scanning yet.</Notice>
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
          title="Policies"
          value={(p) => p.antivirus ?? "none"}
          modes={[
            { value: "none", label: "Disabled" },
            { value: "detect", label: "Detect" },
            { value: "block", label: "Block" },
          ]}
          onChange={(p, v) => {
            if (v === "none") delete p.antivirus;
            else p.antivirus = v;
          }}
        />
      )}
      {onFirewall && (mode !== "off" || s?.active) && (
        <Panel title="Now" className="mb-4">
          <Table head={["Scanner", "Signature version", "Files scanned", "Detected", "Blocked", "Skipped (size or exception)", "Scan errors"]} empty="">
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
