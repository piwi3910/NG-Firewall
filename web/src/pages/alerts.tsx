import { useMutation, useQuery } from "@tanstack/react-query";
import { client, take, useRights } from "../api";
import { CollectionPage, Words } from "../collection";
import { choices, type Item } from "../form";
import { scope, live as onFirewall } from "../scope";
import { Button, Cell, Notice, Panel, Table, Tag, when } from "../ui";
import { disabledField, nameColumn, nameField } from "./collections";

const is = (...t: string[]) => (i: Item) => t.includes(String(i.type));

export function Alerts() {
  const recent = useQuery({ queryKey: ["alerts"], queryFn: () => take(client.GET("/status/alerts")), refetchInterval: 5000, enabled: onFirewall });
  const { operate } = useRights();
  const test = useMutation({ mutationFn: (name: string) => take(client.POST("/tools/alert-test", { body: { name } })) });
  return (
    <CollectionPage
      name="alerts"
      noun="alert"
      title="Alerts"
      about="Tells you by email or webhook when something needs attention. Messages wait while the internet connection is down."
      empty="No alerts yet."
      fresh={() => ({ name: "", type: "email", security: "starttls" })}
      columns={[
        nameColumn,
        { head: "Sends to", cell: (i) => (i.type === "email" ? <Words of={i.recipients} any="nobody" /> : "Webhook") },
        { head: "About", cell: (i) => <Words of={i.events} any="everything" /> },
        {
          head: "Test", live: true,
          cell: (i) => (
            <Button className="whitespace-nowrap" disabled={!operate || test.isPending || scope.kind === "shared"} onClick={() => test.mutate(String(i.name))}>
              Send a test
            </Button>
          ),
        },
      ]}
      fields={[
        nameField,
        {
          key: "type",
          label: "Send by",
          type: "choice",
          options: () => [
            { value: "email", label: "Email" },
            { value: "webhook", label: "Webhook" },
          ],
        },
        { key: "url", label: "Web address", type: "password", show: is("webhook"), help: "Gets a JSON message. Kept secret, because such addresses often hold a key" },
        { key: "recipients", label: "Send to", type: "list", placeholder: "you@example.com", show: is("email") },
        { key: "sender", label: "Send from", placeholder: "firewall@example.com", show: is("email") },
        { key: "server", label: "Mail server", placeholder: "smtp.gmail.com:587", show: is("email") },
        {
          key: "security",
          label: "Encryption",
          type: "choice",
          show: is("email"),
          options: () => [
            { value: "starttls", label: "STARTTLS, usually port 587" },
            { value: "tls", label: "TLS, usually port 465" },
            { value: "none", label: "None" },
          ],
        },
        { key: "username", label: "User name", show: is("email") },
        { key: "password", label: "Password", type: "password", show: is("email"), help: "For Gmail, an app password" },
        { key: "events", label: "About", type: "list", only: true, options: choices("link", "fault", "service", "commit", "sign-in", "storage", "monitor", "schedule", "power", "mobile", "threat", "attack", "quarantine", "update", "access", "module", "container", "certificate", "signatures", "sdwan", "cluster", "firewall", "shared-configuration", "assistant", "ssh-host-key"), help: "Empty means everything" },
        disabledField,
      ]}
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
      {scope.kind !== "shared" && (
        <Panel title="Recent events" className="mt-6">
          <Table head={["Time", "Event", "What happened"]} empty={recent.error?.message ?? "Nothing has happened since the firewall started."}>
            {(recent.data ?? []).map((e, i) => (
              <tr key={i}>
                <Cell className="whitespace-nowrap">{when(e.time)}</Cell>
                <Cell>
                  <Tag tone={e.resolved ? "good" : "plain"}>{e.event}</Tag>
                </Cell>
                <Cell>
                  {e.message}
                  {e.error && <p className="mt-1 text-xs text-warn">Not sent yet. {e.error}</p>}
                </Cell>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
    </CollectionPage>
  );
}
