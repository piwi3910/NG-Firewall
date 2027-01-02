import { useMutation } from "@tanstack/react-query";
import { client, take, useDraft, useEdit, useRights } from "../api";
import { Feature, turn } from "../feature";
import { live } from "../scope";
import { Button, Notice, PageHead, Panel } from "../ui";
import { Section } from "./system";
import { texts } from "../texts/assistant";

/** Asks the service in the draft what it has, which also tests its address and key. */
function Models() {
  const { data } = useDraft();
  const edit = useEdit();
  const { operate } = useRights();
  const find = useMutation({ mutationFn: () => take(client.GET("/assistant/models")) });
  const now = data?.config.assistant?.model;
  const error = find.error?.message ?? find.data?.error ?? edit.error?.message;
  return (
    <Panel
      title="Test connection"
      about={texts.testConnection}
      actions={
        <Button disabled={find.isPending || !data?.config.assistant?.url} onClick={() => find.mutate()}>
          {find.isPending ? "Connecting…" : "List models"}
        </Button>
      }
    >
      <div className="space-y-4 p-4 empty:hidden">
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
      <PageHead title="Assistant" about={texts.assistant} />
      <Feature
        title="Assistant"
        part="assistant"
        value={data.config.assistant?.enabled ? "on" : "off"}
        modes={[
          { value: "off", label: "Off", about: texts.off },
          { value: "on", label: "On", about: texts.on },
        ]}
        onChange={(c, v) => turn(c, "assistant", v === "on")}
      >
      </Feature>
      <div className="space-y-4">
        <Section
          config={data.config}
          part={{
            key: "assistant",
            title: "Settings",
            fields: [
              { key: "url", label: "API base URL", placeholder: "https://api.openai.com/v1", help: texts.url },
              { key: "apiKey", label: "API key", type: "password", help: texts.apiKey },
              { key: "model", label: "Model", help: texts.model },
              { key: "dailyTokens", label: "Daily token limit", type: "number", placeholder: "1000000", help: texts.dailyTokens },
              { key: "checkHours", label: "Automatic analysis interval (hours)", help: texts.checkHours, type: "number", placeholder: "Only when asked" },
              { key: "withoutLogs", label: "Exclude logs, audit log and page contents", type: "check", help: texts.withoutLogs },
            ],
          }}
        />
        {live && <Models />}
      </div>
    </>
  );
}
