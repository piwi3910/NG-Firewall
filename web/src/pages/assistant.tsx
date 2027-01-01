import { useMutation } from "@tanstack/react-query";
import { client, take, useDraft, useEdit, useRights } from "../api";
import { Feature, turn } from "../feature";
import { live } from "../scope";
import { Button, Notice, PageHead, Panel } from "../ui";
import { Section } from "./system";

/** Asks the service in the draft what it has, which also tests its address and key. */
function Models() {
  const { data } = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const find = useMutation({ mutationFn: () => take(client.GET("/assistant/models")) });
  const now = data?.config.assistant?.model;
  const error = find.error?.message ?? find.data?.error ?? edit.error?.message;
  return (
    <Panel title="Test the service">
      <div className="space-y-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="min-w-0 flex-1 basis-60 text-sm text-soft">Asks the service in the draft which models it has. That also shows whether its address and key work. Nothing else is sent.</p>
          <Button disabled={find.isPending || !data?.config.assistant?.url} onClick={() => find.mutate()}>
            {find.isPending ? "Asking…" : "Show its models"}
          </Button>
        </div>
        {error && <Notice tone="bad">{error}</Notice>}
        {find.data && !find.data.error && (
          <>
            <Notice tone="good">{find.data.models.length === 0 ? "It answers, but lists no models. Enter the name yourself." : "The address and key work. Choose a model that can call functions. Whether it can shows with your first question."}</Notice>
            <div className="flex max-h-72 flex-wrap gap-2 overflow-y-auto">
              {find.data.models.map((m) => (
                <Button key={m} aria-pressed={m === now} look={m === now ? "main" : "plain"} disabled={!operate || edit.isPending} onClick={() => edit.mutate((c) => Object.assign(c, { assistant: { ...c.assistant, model: m } }))}>
                  {m}
                </Button>
              ))}
            </div>
          </>
        )}
      </div>
    </Panel>
  );
}

export function AssistantSettings() {
  const { data, error } = useDraft();
  if (!data) return <p className="text-soft">{error?.message ?? "Loading…"}</p>;
  return (
    <>
      <PageHead title="Assistant" about="A language model that you can ask about what is on your screen, on every page. It gets your questions and the parts of the configuration, status and logs that it asks for." />
      <Feature
        title="Assistant"
        part="assistant"
        value={data.config.assistant?.enabled ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: "Nothing runs and nothing is sent." },
          { value: "on", label: "On", about: "You can ask it questions and let it look for problems. It changes nothing by itself." },
        ]}
        onChange={(c, v) => turn(c, "assistant", v === "on")}
      >
        <p className="text-sm text-soft">It needs the address of a service and a model, which you enter below. The button Assistant at the top of every page then opens it.</p>
      </Feature>
      <div className="space-y-5">
        <Section
          config={data.config}
          part={{
            key: "assistant",
            title: "Settings",
            fields: [
              { key: "url", label: "Address of the service", placeholder: "https://api.openai.com/v1", help: "Any service or program that is compatible with OpenAI, also one on your own network, such as http://192.168.1.20:11434/v1" },
              { key: "apiKey", label: "API key", type: "password", help: "From the service. A program of your own may need none" },
              { key: "model", label: "Model", help: "As the service calls it. Save the address and key first to choose from a list below" },
              { key: "dailyTokens", label: "Most tokens in one day", type: "number", placeholder: "1000000", help: "Limits the cost. Empty means no limit for a service with a private IP address, such as a machine of your own" },
              { key: "checkHours", label: "Look for problems every so many hours", type: "number", placeholder: "Only when asked" },
              { key: "withoutLogs", label: "Never send log lines, the audit record or the text of pages", type: "check", help: "They hold addresses, names of devices and who signed in" },
            ],
          }}
        />
        {live && <Models />}
      </div>
    </>
  );
}
