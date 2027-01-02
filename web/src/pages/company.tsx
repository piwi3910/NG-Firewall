import { Link } from "react-router";
import { useDraft } from "../api";
import { PolicyModes } from "../feature";
import type { Field } from "../form";
import { Notice, PageHead } from "../ui";
import { Section } from "./system";
import { texts } from "../texts/company";

const accounts: Field[] = [
  { key: "google", label: "Google Workspace", type: "list", placeholder: "example.com", help: texts.google },
  { key: "microsoft", label: "Microsoft 365", type: "list", placeholder: "example.com", help: texts.microsoft },
  { key: "microsoftDirectory", label: "Directory (tenant) ID", placeholder: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", help: texts.microsoftDirectory },
  { key: "chatgpt", label: "ChatGPT Enterprise", type: "list", placeholder: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", help: texts.chatgpt },
  { key: "openai", label: "OpenAI API", type: "list", placeholder: "org-abc123", help: texts.openai },
  { key: "claude", label: "Claude Enterprise and API", type: "list", placeholder: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", help: texts.claude },
  { key: "slack", label: "Slack Business+ and Enterprise", type: "list", placeholder: "T0123ABCD", help: texts.slack },
];

/** Accounts that people may sign in with, and for which policies that counts. */
export function Company() {
  const draft = useDraft();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const used = config.policies.some((p) => p.companyAccounts && !p.disabled);
  return (
    <>
      <PageHead title="Tenant restrictions" about={texts.tenantRestrictions} />
      <div className="space-y-4">
        {used && !config.decryption?.enabled ? (
          <Notice tone="warn">
            <p>
              Enable <Link to="/decryption">SSL inspection</Link> too, because the firewall has to open the connections to these services.
            </p>
          </Notice>
        ) : (
          <Notice tone="info">
            <p>
              The firewall opens the connections to these services. So each device needs its <Link to="/certificate">certificate</Link>, or it shows warnings there.
            </p>
          </Notice>
        )}
        <Section part={{ key: "companyAccounts", title: "Allowed tenants", about: texts.allowedTenants, fields: accounts }} config={config} />
        <PolicyModes
          title="Policies"
          value={(p) => (p.companyAccounts ? "company" : "any")}
          modes={[
            { value: "any", label: "Any tenant" },
            { value: "company", label: "Allowed tenants only" },
          ]}
          onChange={(p, v) => {
            if (v === "company") p.companyAccounts = true;
            else delete p.companyAccounts;
          }}
        />
      </div>
    </>
  );
}
