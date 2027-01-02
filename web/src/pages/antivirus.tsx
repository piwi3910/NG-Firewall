import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { client, type Config, take, useDraft } from "../api";
import { Feature, type Mode, passing, PolicyModes, turn } from "../feature";
import type { Field } from "../form";
import { domainLists, fileTypes } from "../known";
import { LogLink } from "../logs";
import { live as onFirewall } from "../scope";
import { tcpOptions } from "../services";
import { Cell, Notice, PageHead, Panel, Table, Tag, when } from "../ui";
import { Section } from "./system";
import { texts } from "../texts/antivirus";

const settings: Field[] = [
  {
    key: "onFailure",
    label: "When the scanner is unavailable",
    type: "choice",
    none: "Fail open: pass files unscanned",
    options: () => [{ value: "deny", label: "Fail closed: block files and pages" }],
    help: texts.onFailure,
  },
  { key: "maxSize", label: "Maximum file size (MB)", type: "number", placeholder: "100", help: texts.maxSize },
  { key: "exceptHosts", label: "Scan exceptions (domains)", type: "list", placeholder: "example.com", options: domainLists, help: texts.exceptHosts },
  { key: "exceptFileTypes", label: "Scan exceptions (file types)", type: "list", only: true, any: "None", options: fileTypes, help: texts.exceptFileTypes },
  { key: "ports", label: "HTTP ports", type: "list", placeholder: "80", options: tcpOptions, help: texts.ports },
];

type Scan = "off" | "detect" | "block";

const modes: Mode<Scan>[] = [
  { value: "off", label: "Off", about: texts.off },
  { value: "detect", label: "Detect", about: texts.detect },
  { value: "block", label: "Block", advised: true, about: texts.block },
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
      <PageHead title="Malware scanning" about={texts.malwareScanning} />
      <Feature title="Mode" part="antivirus" value={mode} modes={modes} modules={["platform", "antivirus"]} onChange={choose}>
        {mode === "off" ? null : used.length === 0 ? (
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
