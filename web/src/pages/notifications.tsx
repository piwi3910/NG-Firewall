import { useMutation, useQuery } from "@tanstack/react-query";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { renderSVG } from "uqr";
import { client, take, useDraft, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import type { Field, Item } from "../form";
import { making, type Option } from "../making";
import { timeRanges } from "../policy";
import { live as onFirewall, scope } from "../scope";
import { logPage } from "../search";
import { Button, Cell, CopyButton, Notice, Panel, Table, Tag, when } from "../ui";
import { disabledField, nameColumn, nameField } from "./collections";
import { texts } from "../texts/notifications";

const is = (...t: string[]) => (i: Item) => t.includes(String(i.type));

/** What can happen, as people would say it. */
const kinds: Option[] = Object.entries({
  link: "an interface goes down or comes back",
  sdwan: "an internet line or site goes down or comes back",
  line: "an internet line does not work or is slow",
  mobile: "the mobile connection takes over",
  incident: "the firewall detected an incident, or one is over",
  monitor: "a monitor goes down or comes back",
  watchdog: "the watchdog repaired something, gave up or restarts the firewall",
  "sign-in": "repeated failed sign-ins",
  threat: "a device inside tries to reach a dangerous address",
  malware: "a device downloads a file with malware",
  attack: "a device sends an attack, one from outside got through, or something touches a decoy",
  behaviour: "a device does something unusual for it, such as a new country or a scan",
  quarantine: "a device goes into quarantine or leaves it, or a quarantine rule alerts or waits for approval",
  commit: "a new configuration runs",
  fault: "a configuration could not be applied",
  backup: "a copy of the configuration could not be stored",
  "workload-backup": "a backup of containers and virtual machines failed or works again, or a restore ended",
  service: "a service of the firewall stopped",
  module: "an optional feature stopped",
  container: "one of your containers stopped",
  storage: "a disk fills up or a drive fails",
  hardware: "heat, a fan, a drive, memory or a network card needs attention",
  power: "a power cut, and other news of the UPS",
  time: "the clock has no source, or a receiver fails",
  certificate: "a certificate was received or could not be",
  update: "a newer version, or how an update ended",
  signatures: "new signatures could not be downloaded",
  "load-balancer": "a server of a load balancer goes down or comes back",
  access: "the time of a user or VPN device is over",
  cluster: "news of the members of the cluster",
  firewall: "a managed firewall comes or goes",
  "shared-configuration": "a configuration of the central server was refused",
  assistant: "what the AI assistant noticed",
  "ssh-host-key": "an SSH server shows another key",
  "ssh-request": "somebody waits for approval of an SSH session",
  device: "a device that was never seen before, once you turn that on under Devices",
  "api-key": "an API key expires soon, or its refresh token was copied",
  "change-request": "a change of the configuration waits for approval",
  schedule: "an alert that a schedule or monitor sends",
}).map(([value, label]) => ({ value, label: `${value}: ${label}` }));

const types: Record<string, { label: string; group: string }> = {
  email: { label: "Email (SMTP)", group: "Email" },
  microsoft365: { label: "Email (Microsoft 365)", group: "Email" },
  google: { label: "Email (Google Workspace)", group: "Email" },
  ntfy: { label: "ntfy", group: "Phone" },
  telegram: { label: "Telegram", group: "Phone" },
  pushover: { label: "Pushover", group: "Phone" },
  whatsapp: { label: "WhatsApp Business", group: "Phone" },
  sms: { label: "SMS (Twilio)", group: "Phone" },
  gotify: { label: "Gotify", group: "Phone" },
  slack: { label: "Slack", group: "Chat" },
  teams: { label: "Microsoft Teams", group: "Chat" },
  "google-chat": { label: "Google Chat", group: "Chat" },
  discord: { label: "Discord", group: "Chat" },
  matrix: { label: "Matrix", group: "Chat" },
  pagerduty: { label: "PagerDuty", group: "Others" },
  webhook: { label: "Generic webhook", group: "Others" },
};

/** What to do at the service first. */
const steps: Record<string, ReactNode> = {
  email: "For Gmail, use smtp.gmail.com:587 and an app password. Microsoft is ending passwords for sending mail, so choose Microsoft 365 for that.",
  microsoft365: "In the Entra admin center, register an application, give it the application permission Mail.Send of Microsoft Graph with admin consent, and add a client secret. Such an application may send as anyone in the company, so limit it to one mailbox in Exchange.",
  google: "In the Google Cloud console, turn on the Gmail API and make a service account with a JSON key. In the Google Admin console, allow its client ID the scope https://www.googleapis.com/auth/gmail.send under domain-wide delegation. For a personal account, use Email through a mail server.",
  ntfy: "Install the app ntfy and subscribe to the topic below. Whoever knows the topic can read its messages, so keep the random name.",
  telegram: "Write /newbot to BotFather in Telegram and paste the token it gives. Then send your new bot any message, and find your chat below.",
  pushover: "Install the app Pushover, which costs a few dollars once. At pushover.net, your user key is on the first page. Make an application there for the token.",
  whatsapp: "Meta only takes these messages from a business account with a number of its own, and only in a text that it approved before. Make a template of the category Utility with one variable in the body, such as: Message from the firewall: {{1}} End of message. Meta charges for each message.",
  sms: "This needs an account with a number at Twilio, which charges for each SMS. Some countries require that the sender is registered.",
  gotify: "Make an application in Gotify and paste its token.",
  slack: "At api.slack.com/apps, make an app, turn on Incoming Webhooks and add one for your channel.",
  teams: "In the channel, open Workflows and choose the template that posts to a channel when a webhook request is received. Paste the address it shows.",
  "google-chat": "In the space, open Apps & integrations and add a webhook. This needs Google Workspace.",
  discord: "In the settings of the channel, open Integrations and make a webhook.",
  matrix: "Use the access token of a user who is in the room. In Element, the ID of the room is under Settings, Advanced.",
  pagerduty: "Add the integration Events API v2 to a service and paste its key. The end of a problem also closes the incident.",
  webhook: "The address gets a JSON message with the fields text, event, name, message, time, resolved, rule and importance.",
};

const randomTopic = () => `https://ntfy.sh/fw-${Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => "abcdefghijkmnpqrstuvwxyz23456789"[b % 32]).join("")}`;

/** The topic as a code for the camera. */
function Subscribe({ url }: { url: string }) {
  const m = /^(https?):\/\/([^/]+)\/([A-Za-z0-9_-]+)$/.exec(url);
  if (!m) return null;
  const code = `ntfy://${m[2]}/${m[3]}${m[1] === "http" ? "?secure=false" : ""}`;
  return (
    <div className="mt-2 flex items-center gap-3 text-xs text-soft">
      <img alt="QR code that subscribes the ntfy app" className="w-28 shrink-0 rounded-md" src={`data:image/svg+xml,${encodeURIComponent(renderSVG(code, { border: 2 }))}`} />
      <span className="space-y-1.5">
        <p>Android: scan this with the camera.</p>
        <p>
          iPhone: add the topic <b className="font-mono break-all">{m[3]}</b> in the app.
        </p>
        <CopyButton text={m[3]!} />
        <p>You see the topic only until you save.</p>
      </span>
    </div>
  );
}

/** Lists who wrote to the bot, because Telegram does not show the number of a chat. */
function FindChat({ item, set }: { item: Item; set: (v: unknown) => void }) {
  const find = useMutation({ mutationFn: () => take(client.POST("/tools/telegram-chats", { body: { name: String(item.name ?? "") || undefined, token: String(item.token ?? "") || undefined } })) });
  const chosen = (item.recipients as string[] | undefined) ?? [];
  if (!onFirewall) return null;
  return (
    <div className="mt-2 space-y-2 text-sm">
      <Button disabled={find.isPending || !item.token} onClick={() => find.mutate()}>
        {find.isPending ? "Looking…" : "Detect chat ID"}
      </Button>
      {find.error && <p className="text-xs text-bad">{find.error.message}</p>}
      {find.data?.length === 0 && <p className="text-xs text-warn">Nobody wrote to the bot in the last day. Send it a message in Telegram first.</p>}
      <div className="flex flex-wrap gap-1.5">
        {(find.data ?? [])
          .filter((c) => !chosen.includes(c.id))
          .map((c) => (
            <Button key={c.id} onClick={() => set([...chosen, c.id])}>
              Add {c.title}
            </Button>
          ))}
      </div>
    </div>
  );
}

/** What a search finds in the log now, to see how often a rule would send something. */
function Preview({ search }: { search: string }) {
  const [asked, setAsked] = useState(search);
  useEffect(() => {
    const t = setTimeout(() => setAsked(search), 400);
    return () => clearTimeout(t);
  }, [search]);
  const since = useMemo(() => new Date(Date.now() - 24 * 3600_000).toISOString(), [asked]);
  const found = useQuery({ queryKey: ["event-summary", "rule", asked], queryFn: () => take(client.GET("/events/summary", { params: { query: { search: asked, since, ...(/part:|kind:service/.test(asked) && { kind: "service" as const }) } } })), enabled: onFirewall && asked.trim() !== "" });
  if (!onFirewall || !search.trim()) return null;
  return (
    <p className="mt-1.5 text-xs text-soft">
      {found.error ? (
        <span className="text-bad">{found.error.message}</span>
      ) : found.data ? (
        <>
          {found.data.total.toLocaleString()} of these in the last day.{" "}
          <Link to={logPage(asked, "1440")} target="_blank">
            See them in the log
          </Link>
        </>
      ) : (
        "Counting…"
      )}
    </p>
  );
}

const channelFields: Field[] = [
  nameField,
  {
    key: "type", label: "Type", help: texts.type, type: "choice", options: () => Object.entries(types).map(([value, t]) => ({ value, ...t })),
    // What belongs to one service must not go to another.
    then: (v) => ({ url: v === "ntfy" ? randomTopic() : undefined, token: undefined, account: undefined, recipients: undefined, sender: undefined, ...(v === "email" && { security: "starttls" }) }),
    below: (i) => <p className="mt-1.5 text-xs text-soft">{steps[String(i.type)]}</p>,
  },
  { key: "url", label: "Webhook URL", type: "password", show: is("webhook", "slack", "teams", "google-chat", "discord"), help: texts.url },
  { key: "url", label: "Topic URL", show: is("ntfy"), help: texts.url2, below: (i) => <Subscribe url={String(i.url ?? "")} /> },
  { key: "url", label: "Server URL", help: texts.url3, placeholder: "https://matrix.example.com", show: is("matrix", "gotify") },
  { key: "tenant", label: "Directory (tenant) ID", help: texts.tenant, show: is("microsoft365") },
  { key: "account", label: "Application (client) ID", help: texts.account, show: is("microsoft365") },
  { key: "account", label: "Phone number ID", show: is("whatsapp"), help: texts.account2 },
  { key: "account", label: "Account SID", help: texts.account3, placeholder: "AC…", show: is("sms") },
  { key: "token", label: "Client secret", type: "password", show: is("microsoft365"), help: texts.token },
  { key: "token", label: "JSON key of the service account", type: "password", show: is("google"), help: texts.token2 },
  { key: "token", label: "Token", help: texts.token3, type: "password", show: is("telegram", "pushover", "whatsapp", "matrix", "gotify", "sms") },
  { key: "token", label: "Access token (optional)", help: texts.token4, type: "password", show: is("ntfy"), more: true },
  { key: "token", label: "Integration key", help: texts.token5, type: "password", show: is("pagerduty") },
  { key: "template", label: "Template name", help: texts.template, placeholder: "firewall_message", show: is("whatsapp") },
  { key: "language", label: "Template language", placeholder: "en", show: is("whatsapp"), help: texts.language },
  { key: "recipients", label: "Recipients", help: texts.recipients, type: "list", placeholder: "you@example.com", show: is("email", "microsoft365", "google") },
  { key: "recipients", label: "Phone numbers", help: texts.recipients2, type: "list", placeholder: "+971501234567", show: is("whatsapp", "sms") },
  { key: "recipients", label: "Chat IDs", help: texts.recipients3, type: "list", placeholder: "Number of the chat", show: is("telegram"), below: (i, set) => <FindChat item={i} set={set} /> },
  { key: "recipients", label: "User keys", help: texts.recipients4, type: "list", show: is("pushover") },
  { key: "recipients", label: "Rooms", help: texts.recipients5, type: "list", placeholder: "!abc:example.com", show: is("matrix") },
  { key: "sender", label: "Sender", help: texts.sender, placeholder: "firewall@example.com", show: is("email", "microsoft365", "google") },
  { key: "sender", label: "Twilio sender number", help: texts.sender2, placeholder: "+12025550123", show: is("sms") },
  { key: "server", label: "SMTP server", help: texts.server, placeholder: "smtp.gmail.com:587", show: is("email") },
  {
    key: "security", label: "Encryption", help: texts.security, type: "choice", show: is("email"),
    options: () => [
      { value: "starttls", label: "STARTTLS (587)" },
      { value: "tls", label: "Implicit TLS (465)" },
      { value: "none", label: "None" },
    ],
  },
  { key: "username", label: "Username", help: texts.username, show: is("email") },
  { key: "password", label: "Password", type: "password", show: is("email"), help: texts.password },
  { key: "during", label: "Schedule", type: "list", only: true, options: timeRanges, any: "Always", help: texts.during },
  { key: "rulesOnly", label: "Rules only", type: "check", help: texts.rulesOnly },
  { key: "events", label: "Events", help: texts.events, type: "list", only: true, any: "All events", options: () => kinds, show: (i) => i.rulesOnly !== true },
  disabledField,
];

const what = (i: Item) => (i.look === "log" ? "log" : "events");
const ruleFields: Field[] = [
  nameField,
  {
    key: "look", label: "Trigger", help: texts.look, type: "choice", start: (i) => (i.log ? "log" : "events"),
    options: () => [
      { value: "events", label: "System event" },
      { value: "log", label: "Log match" },
    ],
  },
  { key: "events", label: "Events", help: texts.events2, type: "list", only: true, options: () => kinds, show: (i) => what(i) === "events" },
  {
    key: "log", label: "Log filter", placeholder: "action:blocked policy:guest port:22", show: (i) => what(i) === "log",
    help: texts.log,
    below: (i) => <Preview search={String(i.log ?? "")} />,
  },
  { key: "to", label: "Channels", help: texts.to, type: "list", only: true, options: making((c) => (c.alerts ?? []).map((a) => ({ value: a.name })), "alerts") },
  { key: "text", label: "Message", placeholder: "The name of the rule", help: texts.text },
  { key: "count", label: "Threshold (events)", help: texts.count, type: "number", placeholder: "1" },
  { key: "minutes", label: "Window (minutes)", help: texts.minutes, type: "number", placeholder: "10", show: (i) => Number(i.count ?? 1) > 1 },
  { key: "quietMinutes", label: "Cooldown (minutes)", type: "number", placeholder: "10 for the log, 0 for events", help: texts.quietMinutes },
  { key: "during", label: "Schedule", help: texts.during2, type: "list", only: true, options: timeRanges, any: "Always" },
  {
    key: "importance", label: "Priority", help: texts.importance, type: "choice", none: "By event severity",
    options: () => [
      { value: "low", label: "Low (silent)" },
      { value: "normal", label: "Normal" },
      { value: "high", label: "High" },
    ],
  },
  disabledField,
];

export function Notifications() {
  const recent = useQuery({ queryKey: ["alerts"], queryFn: () => take(client.GET("/status/alerts")), refetchInterval: 5000, enabled: onFirewall });
  const { operate } = useRights();
  const draft = useDraft();
  const test = useMutation({ mutationFn: (name: string) => take(client.POST("/tools/alert-test", { body: { name } })) });
  // The log leads here with a search to make a rule of.
  const [query, setQuery] = useSearchParams();
  const log = query.get("log");
  const channels = draft.data?.config.alerts?.length ?? 0;
  return (
    <>
      <CollectionPage
        minor={channels === 0}
        name="notificationRules"
        noun="notification rule"
        title="Notifications"
        about={texts.notifications}
        empty={channels ? "No notification rules. Channels still send the events selected in them." : "No notification rules. Add a notification channel first."}
        fresh={() => ({ name: "", to: channels === 1 ? [draft.data!.config.alerts![0]!.name] : [] })}
        prefill={log === null ? undefined : { log }}
        onPrefilled={() => setQuery((q) => (q.delete("log"), q), { replace: true })}
        columns={[
          nameColumn,
          { head: "Trigger", cell: (i) => (i.log ? <code className="break-all">{String(i.log)}</code> : <Words of={i.events} any="nothing" />) },
          { head: "Threshold", cell: (i) => (Number(i.count ?? 1) > 1 ? `${String(i.count)} in ${String(i.minutes ?? 10)} minutes` : "every event") },
          { head: "Channels", cell: (i) => <Words of={i.to} any="nobody" /> },
        ]}
        fields={ruleFields}
        convert={{ in: (i) => i, out: ({ look: _look, ...i }) => i }}
      />
      <CollectionPage
        part
        name="alerts"
        noun="notification channel"
        title="Channels"
        about={texts.channels}
        empty="No notification channels yet."
        fresh={() => ({ name: "", type: "email", security: "starttls" })}
        columns={[
          nameColumn,
          { head: "Type", cell: (i) => types[String(i.type)]?.label ?? String(i.type) },
          { head: "To", cell: (i) => ((i.recipients as string[] | undefined)?.length ? <Words of={i.recipients} /> : null) },
          { head: "Events", cell: (i) => (i.rulesOnly ? "what rules send" : <Words of={i.events} any="every event" />) },
          {
            head: "Test", live: true,
            cell: (i) => (
              <Button className="whitespace-nowrap" disabled={!operate || test.isPending || scope.kind === "shared"} onClick={() => test.mutate(String(i.name))}>
                Send test
              </Button>
            ),
          },
        ]}
        fields={channelFields}
      >
        <div className="mt-4 empty:hidden">
          {test.isPending && <p className="text-sm text-soft">Sending a test to {test.variables}…</p>}
          {test.isSuccess && <Notice tone="good">The test for {test.variables} was sent. Check that it arrived.</Notice>}
          {test.error && (
            <Notice tone="bad">
              {test.variables}: {test.error.message}
            </Notice>
          )}
        </div>
      </CollectionPage>
      {scope.kind !== "shared" && (
        <Panel title="Recent events" className="mt-4">
          <Table head={["Time", "Event", "Message", "Delivered to"]} empty={recent.error?.message ?? "Nothing has happened since the firewall started."}>
            {(recent.data ?? []).map((e, i) => (
              <tr key={i}>
                <Cell className="whitespace-nowrap">{when(e.time)}</Cell>
                <Cell>
                  <Tag tone={e.resolved ? "good" : "plain"}>{e.event}</Tag>
                </Cell>
                <Cell>
                  {e.message}
                  {e.error && <p className="mt-1 text-xs text-warn">Pending. {e.error}</p>}
                </Cell>
                <Cell>
                  <Words of={e.sentTo} />
                  {e.rule && <p className="mt-1 text-xs text-soft">rule {e.rule}</p>}
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
    </>
  );
}
