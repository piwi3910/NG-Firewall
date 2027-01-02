import { Link } from "react-router";
import { useDraft } from "../api";
import { PolicyModes } from "../feature";
import type { Field } from "../form";
import { Notice, PageHead } from "../ui";
import { Section } from "./system";

const accounts: Field[] = [
  { key: "google", label: "Google Workspace", type: "list", placeholder: "example.com", help: "The domains of your accounts" },
  { key: "microsoft", label: "Microsoft 365", type: "list", placeholder: "example.com", help: "The domains or directory IDs of your tenants. It needs Entra ID P1 or P2. Private Microsoft accounts are refused too" },
  { key: "microsoftDirectory", label: "Directory ID of your own Microsoft tenant", placeholder: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", help: "Microsoft writes refused sign-ins to the log there" },
  { key: "chatgpt", label: "ChatGPT Enterprise", type: "list", placeholder: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", help: "The IDs of your workspaces" },
  { key: "openai", label: "OpenAI API", type: "list", placeholder: "org-abc123", help: "The IDs of your organizations" },
  { key: "claude", label: "Claude Enterprise and API", type: "list", placeholder: "3f2504e0-4f89-41d3-9a0c-0305e82c3301", help: "The IDs of your organizations" },
  { key: "slack", label: "Slack Business+ and Enterprise", type: "list", placeholder: "T0123ABCD", help: "The IDs of your workspaces. The first is the one that asks" },
];

/** Accounts that people may sign in with, and for which policies that counts. */
export function Company() {
  const draft = useDraft();
  if (!draft.data) return <p className="text-soft">{draft.error?.message ?? "Loading…"}</p>;
  const { config } = draft.data;
  const used = config.policies.some((p) => p.companyAccounts && !p.disabled);
  return (
    <>
      <PageHead title="Tenant restrictions" about="Lets people use Google, Microsoft, ChatGPT, Claude and Slack with the accounts of your company, and not with private ones. The firewall tells the service which accounts are yours, and the service refuses the others." />
      <div className="space-y-4">
        {used && !config.decryption?.enabled ? (
          <Notice tone="warn">
            <p>
              Turn on <Link to="/decryption">SSL inspection</Link> too, because the firewall has to open the connections to these services.
            </p>
          </Notice>
        ) : (
          <Notice tone="info">
            <p>
              The firewall opens the connections to these services. So each device needs its <Link to="/certificate">certificate</Link>, or it shows warnings there.
            </p>
          </Notice>
        )}
        <Section part={{ key: "companyAccounts", title: "Accounts of your company", about: "A service without an entry stays as it is.", fields: accounts }} config={config} />
        <PolicyModes
          title="Where it counts"
          about="The policies for the devices that may only use company accounts."
          value={(p) => (p.companyAccounts ? "company" : "any")}
          modes={[
            { value: "any", label: "Any account" },
            { value: "company", label: "Company accounts only" },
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
