import { useQuery } from "@tanstack/react-query";
import { Eye, Trash2 } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Link } from "react-router";
import { client, take, useAction, useDraft } from "../api";
import { Feature, turn } from "../feature";
import { Changes } from "../commit";
import type { components } from "../schema";
import { Button, Check, Dialog, IconButton, Notice, PageHead, Panel, Tag, when } from "../ui";
import { Section } from "./system";

type Entry = components["schemas"]["ConversationEntry"];
type Proposal = components["schemas"]["Proposal"];

const tones = { high: "bad", medium: "warn", low: "plain" } as const;

/** Text from the outside service is only ever shown as text, never as links or pictures, which could carry data out. */
const Plain = ({ children }: { children: string }) => <p className="max-w-prose break-words whitespace-pre-wrap">{children}</p>;

function Apply({ conversation, title, proposal, onClose }: { conversation: string; title: string; proposal: Proposal; onClose: () => void }) {
  const [timed, setTimed] = useState(true);
  const apply = useAction(() =>
    take(
      client.POST("/assistant/conversations/{id}/proposals/{number}/apply", {
        params: { path: { id: conversation, number: proposal.number } },
        body: { confirmMinutes: timed ? 5 : 0 },
      }),
    ),
  );
  return (
    <Dialog side title={`Apply: ${title}`} onClose={onClose}>
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          apply.mutate(undefined, { onSuccess: onClose });
        }}
      >
        {apply.error && <Notice tone="bad">{apply.error.message}</Notice>}
        <p>This changes the running configuration right away. Other changes in the draft stay there.</p>
        <Warnings list={proposal.warnings} />
        <Changes list={proposal.changes} none="Nothing changes." />
        <div>
          <Check checked={timed} onChange={(e) => setTimed(e.target.checked)}>
            Go back by itself unless I confirm within 5 minutes
          </Check>
          <p className="mt-1 pl-[26px] text-xs text-soft">Protects you if the change cuts off your own access.</p>
        </div>
        <div className="flex justify-end gap-2 border-t border-line pt-4">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={apply.isPending}>
            {apply.isPending ? "Applying…" : "Apply these changes"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

const Warnings = ({ list }: { list: string[] }) =>
  list.length > 0 && (
    <Notice tone="warn">
      <p className="font-semibold">Look at this first</p>
      <ul className="mt-1 space-y-1">
        {list.map((w) => (
          <li key={w}>{w}</li>
        ))}
      </ul>
    </Notice>
  );

function Fix({ conversation, entry, proposal }: { conversation: string; entry: Entry; proposal: Proposal }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="space-y-4 rounded-md border border-line-strong p-4">
      <div className="flex flex-wrap items-center gap-2">
        <Tag>Proposed fix</Tag>
        <h3 className="min-w-0 flex-1 basis-48 font-semibold break-words">{entry.text}</h3>
        {proposal.applied !== undefined ? (
          <Tag tone="good">applied as version {proposal.applied}</Tag>
        ) : (
          <Button look="main" onClick={() => setOpen(true)}>
            Review and apply
          </Button>
        )}
      </div>
      <Plain>{proposal.reason}</Plain>
      <Changes list={proposal.changes} none="Nothing changes." />
      {open && <Apply conversation={conversation} title={entry.text} proposal={proposal} onClose={() => setOpen(false)} />}
    </div>
  );
}

function Row({ conversation, entry }: { conversation: string; entry: Entry }) {
  switch (entry.kind) {
    case "question":
      return (
        <div className="rounded-md bg-hover px-4 py-3">
          <p className="mb-1 text-xs text-soft">Question, {when(entry.time)}</p>
          <Plain>{entry.text}</Plain>
        </div>
      );
    case "step":
      return (
        <p className="flex items-start gap-2 text-sm break-words text-soft">
          <Eye size={14} aria-hidden className="mt-0.5 shrink-0" /> <span className="min-w-0">{entry.text}</span>
        </p>
      );
    case "problem": {
      const [title, ...detail] = entry.text.split("\n");
      return (
        <div className="space-y-2 rounded-md border border-line-strong p-4">
          <div className="flex flex-wrap items-center gap-2">
            <Tag tone={tones[entry.severity ?? "low"]}>{entry.severity} problem</Tag>
            <h3 className="min-w-0 font-semibold break-words">{title}</h3>
          </div>
          <Plain>{detail.join("\n")}</Plain>
        </div>
      );
    }
    case "proposal":
      return entry.proposal ? <Fix conversation={conversation} entry={entry} proposal={entry.proposal} /> : null;
    case "error":
      return <Notice tone="bad">{entry.text}</Notice>;
    default:
      return <Plain>{entry.text}</Plain>;
  }
}

function Ask({ label, busy, onAsk }: { label: string; busy: boolean; onAsk: (text: string, done: () => void) => void }) {
  const [text, setText] = useState("");
  const send = (e: FormEvent) => {
    e.preventDefault();
    if (text.trim()) onAsk(text, () => setText(""));
  };
  return (
    <form onSubmit={send} className="flex items-end gap-2 max-sm:flex-col max-sm:items-stretch">
      <textarea
        aria-label={label}
        placeholder={label}
        rows={2}
        maxLength={8000}
        className="field"
        value={text}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing && !busy) send(e);
        }}
      />
      <Button look="main" type="submit" disabled={busy || !text.trim()}>
        Ask
      </Button>
    </form>
  );
}

function Talk({ id, onGone }: { id: string; onGone: () => void }) {
  const c = useQuery({
    queryKey: ["conversation", id],
    queryFn: () => take(client.GET("/assistant/conversations/{id}", { params: { path: { id } } })),
    refetchInterval: (q) => (q.state.data?.info.busy ? 1000 : false),
  });
  const more = useAction((text: string) => take(client.POST("/assistant/conversations/{id}", { params: { path: { id } }, body: { text } })));
  const remove = useAction(() => take(client.DELETE("/assistant/conversations/{id}", { params: { path: { id } } })));
  if (!c.data) return <Panel className="p-5">{c.error ? <Notice tone="bad">{c.error.message}</Notice> : <p className="text-soft">Loading…</p>}</Panel>;
  const { info, entries } = c.data;
  return (
    <Panel>
      <div className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
        <div className="min-w-0">
          <h2 className="font-semibold break-words">{info.title}</h2>
          <p className="text-xs text-soft">
            {info.user}, {when(info.started)}
          </p>
        </div>
        <IconButton label={info.busy ? "Stop and remove" : "Remove the conversation"} disabled={remove.isPending} onClick={() => remove.mutate(undefined, { onSuccess: onGone })}>
          <Trash2 size={16} />
        </IconButton>
      </div>
      <div className="space-y-4 p-5" aria-live="polite">
        {entries.map((e, i) => (
          <Row key={i} conversation={id} entry={e} />
        ))}
        {info.busy && <p className="animate-pulse text-soft">Working…</p>}
      </div>
      <div className="space-y-3 border-t border-line p-5">
        {(more.error ?? remove.error) && <Notice tone="bad">{(more.error ?? remove.error)?.message}</Notice>}
        <Ask label="Ask something more" busy={info.busy || more.isPending} onAsk={(text, done) => more.mutate(text, { onSuccess: done })} />
      </div>
    </Panel>
  );
}

export function Assistant() {
  const state = useQuery({ queryKey: ["assistant"], queryFn: () => take(client.GET("/assistant")), refetchInterval: 5000 });
  const [chosen, setChosen] = useState<string | null>(null);
  const ask = useAction((text: string) => take(client.POST("/assistant/conversations", { body: { text } })));
  const check = useAction(() => take(client.POST("/assistant/check")));
  const error = state.error ?? ask.error ?? check.error;
  const s = state.data;
  return (
    <>
      <PageHead title="Assistant" about="Ask about this firewall, or let it look for problems. It reads, and proposes fixes. Nothing changes until you apply one.">
        {s?.enabled && (
          <Button disabled={check.isPending} onClick={() => check.mutate(undefined, { onSuccess: (c) => setChosen(c.info.id) })}>
            Check the firewall
          </Button>
        )}
      </PageHead>
      <div className="space-y-5">
        {error && <Notice tone="bad">{error.message}</Notice>}
        {s && !s.enabled && (
          <Notice tone="warn">
            The assistant is off. Turn it on under <Link to="/assistant-settings">Assistant settings</Link>.
          </Notice>
        )}
        {s?.enabled && (
          <Panel className="space-y-3 p-5">
            <Ask label="What do you want to know?" busy={ask.isPending} onAsk={(text, done) => ask.mutate(text, { onSuccess: (c) => (setChosen(c.info.id), done()) })} />
            <p className="text-xs text-soft">
              Your question and what it looks at go to {s.model}, an outside service. Passwords and keys are removed first. {s.tokensToday.toLocaleString()} of {s.dailyTokens.toLocaleString()} tokens used today.
            </p>
          </Panel>
        )}
        {chosen && <Talk key={chosen} id={chosen} onGone={() => setChosen(null)} />}
        {s && s.conversations.length > 0 && (
          <Panel title="Conversations">
            <ul className="divide-y divide-line">
              {s.conversations.map((c) => (
                <li key={c.id}>
                  <button type="button" aria-current={c.id === chosen} className={`flex w-full flex-wrap items-center gap-2 px-5 py-3 text-left hover:bg-hover ${c.id === chosen ? "bg-hover" : ""}`} onClick={() => setChosen(c.id)}>
                    <span className="min-w-0 flex-1 basis-60 break-words">{c.title}</span>
                    {c.busy && <Tag>working</Tag>}
                    {c.problems > 0 && <Tag tone="warn">{c.problems === 1 ? "1 problem" : `${c.problems} problems`}</Tag>}
                    {c.proposals > 0 && <Tag>{c.proposals === 1 ? "1 open fix" : `${c.proposals} open fixes`}</Tag>}
                    <span className="text-xs text-soft">
                      {c.user}, {when(c.started)}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </Panel>
        )}
      </div>
    </>
  );
}

export function AssistantSettings() {
  const { data, error } = useDraft();
  if (!data) return <p className="text-soft">{error?.message ?? "Loading…"}</p>;
  return (
    <>
      <PageHead title="Assistant settings" about="The assistant is an outside service. It gets your questions and the parts of the configuration, status and logs that it asks for." />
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
        <p className="text-sm text-soft">It needs a key for the Claude API, which you enter below. You pay the service for what you use.</p>
      </Feature>
      <div>
        <Section
          config={data.config}
          part={{
            key: "assistant",
            title: "Settings",
            fields: [
              { key: "apiKey", label: "Key for the Claude API", type: "password", help: "Make one at platform.claude.com. You pay the service for what you use" },
              { key: "withoutLogs", label: "Never send log lines or the audit record", type: "check", help: "Logs hold addresses, names of devices and who signed in" },
              { key: "checkHours", label: "Look for problems every so many hours", type: "number", placeholder: "Only when asked" },
              { key: "dailyTokens", label: "Most tokens in one day", type: "number", placeholder: "1000000", help: "Limits the cost. The assistant page shows how many were used" },
              { key: "model", label: "Model", placeholder: "claude-opus-5-6" },
              { key: "url", label: "Address of the service", placeholder: "Anthropic", help: "Only for a gateway of your own that speaks the Claude API" },
            ],
          }}
        />
      </div>
    </>
  );
}
