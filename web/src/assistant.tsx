import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Eye, Minus, Send, Settings, Sparkles, Trash2, X } from "lucide-react";
import { createContext, type FormEvent, useContext, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Link, useLocation } from "react-router";
import { client, take, useAction } from "./api";
import { Asking, dialogs, readScreen } from "./asking";
import { Changes } from "./commit";
import type { Panel } from "./panels";
import type { components } from "./schema";
import { scope } from "./scope";
import { Button, Check, Dialog, IconButton, Notice, Tag, when } from "./ui";

type Entry = components["schemas"]["ConversationEntry"];
type Proposal = components["schemas"]["Proposal"];
type Screen = components["schemas"]["Screen"];

const Away = createContext<() => void>(() => {});

/** Text from the outside service is only ever shown as text, never as links or pictures, which could carry data out. */
const tones = { high: "bad", medium: "warn", low: "plain" } as const;

export const sensitive = { access: "who gets in", data: "where data of this firewall goes" } as const;

const Plain = ({ children }: { children: string }) => <p className="break-words whitespace-pre-wrap">{children}</p>;

function Apply({ conversation, title, proposal, onClose }: { conversation: string; title: string; proposal: Proposal; onClose: () => void }) {
  const [timed, setTimed] = useState(true);
  const touches = proposal.touches ?? [];
  const [looked, setLooked] = useState(touches.length === 0);
  const away = useContext(Away);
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
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          apply.mutate(undefined, {
            onSuccess: () => {
              onClose();
              // The question whether to keep it is on the page, which the panel covers.
              if (timed) away();
            },
          });
        }}
      >
        {apply.error && <Notice tone="bad">{apply.error.message}</Notice>}
        <p>This changes the running configuration right away. Other changes in the draft stay there.</p>
        <Warnings list={proposal.warnings} />
        <Changes list={proposal.changes} none="Nothing changes." />
        {touches.length > 0 && (
          <Notice tone="bad">
            <p className="font-semibold">This changes {touches.map((t) => sensitive[t]).join(" and ")}</p>
            <p className="mt-1 mb-2">Somebody who misleads the assistant, such as with text in a log, would try exactly this. Apply it only if you want this change yourself.</p>
            <Check checked={looked} onChange={(e) => setLooked(e.target.checked)}>
              I read the changes above and want them
            </Check>
          </Notice>
        )}
        <div>
          <Check checked={timed} onChange={(e) => setTimed(e.target.checked)}>
            Go back by itself unless I confirm within 5 minutes
          </Check>
          <p className="mt-1 pl-[26px] text-xs text-soft">Protects you if the change cuts off your own access.</p>
        </div>
        <div className="flex justify-end gap-2 border-t border-line pt-4">
          <Button onClick={onClose}>Cancel</Button>
          <Button look="main" type="submit" disabled={apply.isPending || !looked}>
            {apply.isPending ? "Applying…" : "Apply these changes"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export const Warnings = ({ list }: { list: string[] }) =>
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
    <div className="space-y-4 rounded-md border border-line-strong p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Tag>Proposed fix</Tag>
        {proposal.touches?.map((t) => (
          <Tag key={t} tone="bad">
            changes {sensitive[t]}
          </Tag>
        ))}
        <h3 className="min-w-0 flex-1 basis-40 font-semibold break-words">{entry.text}</h3>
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
          <p className="mb-1 text-xs break-words text-soft">
            {when(entry.time)}
            {entry.screen && `, about ${entry.screen}`}
          </p>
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
        <div className="space-y-2 rounded-md border border-line-strong p-3">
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


function Talk({ id, onGone }: { id: string; onGone: () => void }) {
  const c = useConversation(id);
  const end = useRef<HTMLDivElement>(null);
  const count = c.data?.entries.length ?? 0;
  useEffect(() => {
    // It returns a promise in newer browsers, which an effect may not.
    void end.current?.scrollIntoView({ block: "nearest" });
  }, [count, c.data?.info.busy]);
  if (!c.data)
    return c.error ? (
      <div className="space-y-3">
        <Notice tone="bad">{c.error.message}</Notice>
        <Button onClick={onGone}>Start a new conversation</Button>
      </div>
    ) : (
      <p className="text-soft">Loading…</p>
    );
  return (
    <div className="space-y-4" aria-live="polite">
      {c.data.entries.map((e, i) => (
        <Row key={i} conversation={id} entry={e} />
      ))}
      {c.data.info.busy && <p className="animate-pulse text-soft">Working…</p>}
      <div ref={end} />
    </div>
  );
}

const useConversation = (id: string) =>
  useQuery({
    queryKey: ["conversation", id],
    queryFn: () => take(client.GET("/assistant/conversations/{id}", { params: { path: { id } } })),
    refetchInterval: (q) => (q.state.data?.info.busy ? 1000 : false),
    enabled: id !== "",
  });

/**
 * An element that is always on top. A dialog makes everything outside of it
 * unusable, so while one is open the element is in there.
 */
function useTop() {
  const [host] = useState(() => {
    const e = document.createElement("div");
    e.setAttribute("data-assistant", "");
    return e;
  });
  const [over, setOver] = useState("");
  useLayoutEffect(() => {
    const place = () => {
      const top = dialogs().at(-1);
      setOver(top?.getAttribute("aria-label") ?? "");
      // Moving it would close a dialog of its own.
      if (host.parentElement !== (top ?? document.body) && !host.querySelector("dialog[open]")) (top ?? document.body).append(host);
    };
    place();
    const watch = new MutationObserver(place);
    watch.observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ["open"] });
    document.documentElement.setAttribute("data-assisted", "");
    return () => {
      watch.disconnect();
      document.documentElement.removeAttribute("data-assisted");
      host.remove();
    };
  }, [host]);
  return { host, over };
}

/** The chat over the right side of every page. page names the page behind it. Minimized it stays, with what was typed. */
export function AssistantPanel({ panel, page, chosen, choose }: { panel: Panel; page: string; chosen: string; choose: (id: string) => void }) {
  const { host, over } = useTop();
  const { pathname, search } = useLocation();
  const [text, setText] = useState("");
  const [look, setLook] = useState(true);
  const input = useRef<HTMLTextAreaElement>(null);
  const state = useQuery({ queryKey: ["assistant"], queryFn: () => take(client.GET("/assistant")), refetchInterval: panel.shown && 5000 });
  const talk = useConversation(chosen);
  const ask = useAction((q: { text: string; screen?: Screen }) =>
    take(chosen ? client.POST("/assistant/conversations/{id}", { params: { path: { id: chosen } }, body: q }) : client.POST("/assistant/conversations", { body: q })),
  );
  const check = useAction(() => take(client.POST("/assistant/check")));
  const remove = useAction((id: string) => take(client.DELETE("/assistant/conversations/{id}", { params: { path: { id } } })));
  const s = state.data;
  const title = [scope.kind === "own" ? "" : `${scope.kind === "shared" ? "shared configuration" : "firewall"} ${scope.name}: `, page, over && `, ${over}`].join("");
  const busy = ask.isPending || check.isPending || (chosen !== "" && (talk.data?.info.busy ?? true));
  const error = ask.error ?? check.error ?? remove.error ?? state.error;
  useEffect(() => {
    if (panel.shown) input.current?.focus();
  }, [chosen, s?.enabled, panel.shown]);
  const send = (words: string, done?: () => void) =>
    ask.mutate({ text: words, screen: look ? { page: (pathname + search).slice(0, 500), title: title.slice(0, 500), text: s?.withoutLogs ? undefined : readScreen() } : undefined }, { onSuccess: (c) => (choose(c.info.id), done?.()) });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (text.trim() && !busy) send(text, () => setText(""));
  };
  return createPortal(
    <Away value={panel.minimize}>
      <Asking value={null}>
        <aside
          aria-label="Assistant"
          inert={!panel.shown} // and not invisible: with reduced motion, that reaches the parts one after the other
          className={`fixed inset-y-0 right-0 z-40 flex w-full flex-col border-l border-line-strong bg-raised text-left shadow-2xl sm:w-[420px] ${panel.shown ? "" : "opacity-0"}`}
          onKeyDown={(e) => {
            // Escape would also close the dialog that the panel is in.
            if (e.key !== "Escape" || e.defaultPrevented || e.nativeEvent.isComposing) return;
            e.preventDefault();
            e.nativeEvent.stopPropagation();
            panel.minimize();
          }}
        >
          <header className="flex min-h-[var(--bar)] items-center gap-1 border-b border-line px-4 py-1.5">
            {chosen ? (
              <IconButton label="All conversations" onClick={() => choose("")}>
                <ArrowLeft size={16} />
              </IconButton>
            ) : (
              <Sparkles size={16} aria-hidden className="mr-1 text-link" />
            )}
            <h2 className="min-w-0 flex-1 truncate font-semibold">{(chosen && talk.data?.info.title) || "Assistant"}</h2>
            {chosen && (
              <IconButton label={talk.data?.info.busy ? "Stop and remove the conversation" : "Remove the conversation"} disabled={remove.isPending} onClick={() => remove.mutate(chosen, { onSuccess: () => choose("") })}>
                <Trash2 size={16} />
              </IconButton>
            )}
            <IconButton label="Minimize the assistant" onClick={panel.minimize}>
              <Minus size={18} />
            </IconButton>
            <IconButton label="Close the assistant" onClick={panel.close}>
              <X size={18} />
            </IconButton>
          </header>
          <div className="min-h-0 flex-1 overflow-y-auto p-4">
            {s && !s.enabled ? (
              <div className="space-y-3">
                <p>The assistant answers questions about what is on your screen, looks for problems and proposes fixes. It is off.</p>
                <p className="text-soft">It works with any service or program that is compatible with OpenAI. Enter its address and a model, and commit.</p>
                {over ? (
                  <p className="text-soft">Close the dialog to go to the settings.</p>
                ) : (
                  <Link to="/assistant" className="az-btn az-btn--primary" onClick={panel.minimize}>
                    <Settings size={16} aria-hidden /> Set it up
                  </Link>
                )}
              </div>
            ) : chosen ? (
              <Talk key={chosen} id={chosen} onGone={() => choose("")} />
            ) : (
              s && (
                <div className="space-y-4">
                  <p className="text-soft">Ask about this page or anything else on the firewall. It reads and proposes. Nothing changes until you apply a fix.</p>
                  <div className="flex flex-col items-start gap-2">
                    {look && (
                      <>
                        <Button disabled={busy} onClick={() => send("Explain what I see here.")}>
                          Explain what I see here
                        </Button>
                        <Button disabled={busy} onClick={() => send("Is anything wrong with what I see here, and what should I do about it?")}>
                          Is anything wrong here?
                        </Button>
                      </>
                    )}
                    <Button disabled={busy} onClick={() => check.mutate(undefined, { onSuccess: (c) => choose(c.info.id) })}>
                      Check the whole firewall
                    </Button>
                  </div>
                  {s.conversations.length > 0 && (
                    <section>
                      <h3 className="mb-1 font-semibold">Earlier</h3>
                      <ul className="-mx-4 divide-y divide-line border-y border-line">
                        {s.conversations.map((c) => (
                          <li key={c.id}>
                            <button type="button" className="flex w-full flex-wrap items-center gap-2 px-4 py-2.5 text-left hover:bg-hover" onClick={() => choose(c.id)}>
                              <span className="w-full break-words">{c.title}</span>
                              <span className="text-xs text-soft">
                                {c.user}, {when(c.started)}
                              </span>
                              {c.busy && <Tag>working</Tag>}
                              {c.problems > 0 && <Tag tone="warn">{c.problems === 1 ? "1 problem" : `${c.problems} problems`}</Tag>}
                              {c.proposals > 0 && <Tag>{c.proposals === 1 ? "1 open fix" : `${c.proposals} open fixes`}</Tag>}
                            </button>
                          </li>
                        ))}
                      </ul>
                    </section>
                  )}
                </div>
              )
            )}
          </div>
          {(error || s?.enabled) && (
            <form onSubmit={submit} className="space-y-2.5 border-t border-line p-4">
              {error && <Notice tone="bad">{error.message}</Notice>}
              {s?.enabled && (
                <>
                  <div className="flex items-end gap-2">
                    <textarea
                      ref={input}
                      aria-label="Your question"
                      placeholder={chosen ? "Ask something more" : "What do you want to know?"}
                      rows={2}
                      maxLength={8000}
                      className="field resize-none"
                      value={text}
                      onChange={(e) => setText(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) submit(e);
                      }}
                    />
                    <IconButton label="Ask" type="submit" disabled={busy || !text.trim()}>
                      <Send size={16} />
                    </IconButton>
                  </div>
                  <Check checked={look} onChange={(e) => setLook(e.target.checked)}>
                    <span className="break-words">Include this screen: {title}</span>
                  </Check>
                  <p className="text-xs text-soft">
                    Goes to {s.model}, without passwords and keys{s.withoutLogs && ", log lines and the text of the page"}. {s.tokensToday.toLocaleString()}{s.dailyTokens !== undefined && ` of ${s.dailyTokens.toLocaleString()}`} tokens used today.
                  </p>
                </>
              )}
            </form>
          )}
        </aside>
      </Asking>
    </Away>,
    host,
  );
}
