import { Download, Pause, Play } from "lucide-react";
import { type RefObject, useEffect, useRef, useState } from "react";
import type { Terminal } from "@xterm/xterm";
import { base, client, take } from "./api";
import { type Cast, type Mark, reader, shorten } from "./cast";
import { Button, Check, Dialog, IconButton, Notice, Tag } from "./ui";
import { Select } from "./picker";

/** Nobody wants to wait longer for the next text. */
const pause = 2;
const speeds = ["1", "2", "4", "8"].map((v) => ({ value: v, label: `${v}×` }));

export const castAt = (id: string) => `${base}/status/bastion/recordings/${encodeURIComponent(id)}`;

const clock = (s: number) => {
  const two = (n: number) => String(Math.floor(n)).padStart(2, "0");
  return `${s >= 3600 ? `${Math.floor(s / 3600)}:` : ""}${two((s % 3600) / 60)}:${two(s % 60)}`;
};

/** A terminal that only shows something, in letters as large as fit. */
function useScreen(box: RefObject<HTMLDivElement | null>, cast?: Cast) {
  const [term, setTerm] = useState<Terminal>();
  useEffect(() => {
    const at = box.current;
    if (!cast || !at) return;
    let gone = false;
    let end = () => {};
    const start = async () => {
      const [{ Terminal }] = await Promise.all([import("@xterm/xterm"), import("@xterm/xterm/css/xterm.css"), document.fonts.load('13px "Geist Mono"').catch(() => [])]);
      if (gone) return;
      const s = getComputedStyle(at);
      const t = new Terminal({
        cols: cast.columns,
        rows: cast.rows,
        disableStdin: true,
        scrollback: 5000,
        fontFamily: s.fontFamily,
        convertEol: Boolean(cast.command), // such a one can have run without a screen
        theme: { background: s.backgroundColor, foreground: s.color, cursor: s.color, cursorAccent: s.backgroundColor, selectionBackground: s.borderTopColor },
      });
      const fit = () => (t.options.fontSize = Math.max(7, Math.min(14, Math.floor((at.clientWidth - 16) / t.cols / 0.61))));
      fit();
      t.open(at);
      t.onResize(fit);
      end = () => t.dispose();
      setTerm(t);
    };
    void start();
    return () => {
      gone = true;
      end();
      setTerm(undefined);
    };
  }, [box, cast]);
  return term;
}

const show = (t: Terminal, m: Mark) => (m.size ? t.resize(...m.size) : t.write(m.text!));

/** Sends what an administrator types in the session of somebody else, in order and not a request for each key. */
function useTyping(id: string, term: Terminal | undefined, on: boolean, failed: (text: string) => void) {
  const fail = useRef(failed);
  fail.current = failed;
  useEffect(() => {
    if (!term || !on) return;
    let waiting = "";
    let busy = false;
    const send = async () => {
      if (busy) return;
      busy = true;
      try {
        while (waiting) {
          const text = waiting.slice(0, 4000);
          waiting = waiting.slice(text.length);
          await take(client.POST("/status/bastion/sessions/{id}/input", { params: { path: { id } }, body: { text } }));
        }
      } catch (e) {
        waiting = "";
        fail.current((e as Error).message);
      }
      busy = false;
    };
    term.options.disableStdin = false;
    term.focus();
    const typed = term.onData((text) => {
      waiting += text;
      void send();
    });
    return () => {
      typed.dispose();
      term.options.disableStdin = true;
    };
  }, [id, term, on]);
}

/** Plays the recording of an SSH session, or shows a session while it goes on. */
export function Player({ id, title, live = false, joins = false, onClose }: { id: string; title: string; live?: boolean; joins?: boolean; onClose: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const marks = useRef<Mark[]>([]);
  const shown = useRef(0); // how many of the marks are on the screen
  const [cast, setCast] = useState<Cast>();
  const [length, setLength] = useState(0);
  const [state, setState] = useState<"loading" | "live" | "ready">("loading");
  const [error, setError] = useState("");
  const [playing, setPlaying] = useState(!live);
  const [speed, setSpeed] = useState("1");
  const [skip, setSkip] = useState(true);
  const [at, setAt] = useState(0);
  const term = useScreen(box, cast);
  const [joined, setJoined] = useState(false);
  useTyping(id, term, joined && state === "live", setError);

  useEffect(() => {
    const stop = new AbortController();
    marks.current = [];
    const load = async () => {
      const r = await fetch(`${castAt(id)}${live ? "?follow=true" : ""}`, { signal: stop.signal });
      if (!r.ok || !r.body) throw new Error(((await r.json().catch(() => null)) as { message?: string } | null)?.message ?? "The recording cannot be loaded.");
      const take = reader(
        (c) => {
          setCast(c);
          if (live) setState("live");
        },
        (m) => marks.current.push(m),
      );
      const text = new TextDecoder();
      const body = r.body.getReader();
      for (;;) {
        const { done, value } = await body.read();
        if (done) break;
        take(text.decode(value, { stream: true }));
        if (live) setLength((n) => n + 1);
      }
      setLength(marks.current.length);
      setState("ready");
    };
    load().catch((e: Error) => stop.signal.aborted || setError(e.message));
    return () => stop.abort();
  }, [id, live]);

  const list = useRef<Mark[]>([]);
  if (state === "ready" && list.current.length !== marks.current.length) list.current = shorten(marks.current, skip ? pause : Infinity);
  const total = list.current.at(-1)?.at ?? 0;

  // What is new in a session that goes on.
  useEffect(() => {
    if (!term || state === "ready" && !live) return;
    for (const m of marks.current.slice(shown.current)) show(term, m);
    shown.current = marks.current.length;
  }, [term, length, state, live]);

  /** Shows the screen at a time. Going back starts from the beginning. */
  const seek = (to: number) => {
    if (!term || !cast) return;
    let n = shown.current;
    if (n > 0 && (list.current[n - 1]?.at ?? 0) > to) {
      term.reset();
      term.resize(cast.columns, cast.rows);
      n = 0;
    }
    for (; n < list.current.length && list.current[n]!.at <= to; n++) show(term, list.current[n]!);
    shown.current = n;
    setAt(to);
  };
  const latest = useRef(seek);
  latest.current = seek;

  useEffect(() => {
    if (!playing || state !== "ready" || !term) return;
    let was = performance.now();
    let now = at;
    const t = setInterval(() => {
      const time = performance.now();
      now = Math.min(total, now + ((time - was) / 1000) * Number(speed));
      was = time;
      latest.current(now);
      if (now >= total) setPlaying(false);
    }, 50);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `at` changes with each step
  }, [playing, state, term, speed, total]);

  const jump = (to: number) => {
    const on = playing;
    setPlaying(false);
    seek(to);
    if (on) setTimeout(() => setPlaying(true));
  };

  return (
    <Dialog title={title} wide onClose={onClose}>
      <div className="space-y-3 p-4">
        {error && <Notice tone="bad">{error}</Notice>}
        <div className="overflow-auto rounded-md border border-line bg-page p-2">
          <div ref={box} data-private className="min-h-64 border-line-strong [&_.xterm-viewport]:bg-page! bg-page font-mono text-ink" />
        </div>
        <div className="flex flex-wrap items-center gap-3 text-sm">
          {state === "live" ? (
            <>
              <Tag tone="good">Live</Tag>
              <span className="flex-1 text-soft">{joined ? "You type in the session of the user, who sees your name." : "You see what the user sees."}</span>
              {joins && <Button onClick={() => setJoined(!joined)}>{joined ? "Only watch" : "Join"}</Button>}
            </>
          ) : state === "ready" ? (
            <>
              <IconButton
                label={playing ? "Pause" : "Play"}
                onClick={() => {
                  if (!playing && at >= total) seek(0);
                  setPlaying(!playing);
                }}
              >
                {playing ? <Pause size={16} /> : <Play size={16} />}
              </IconButton>
              <input type="range" aria-label="Position" aria-valuetext={clock(at)} className="min-w-32 flex-1 accent-current" min={0} max={total || 1} step={0.1} value={at} onChange={(e) => jump(Number(e.target.value))} />
              <span className="font-mono tabular-nums">
                {clock(at)} / {clock(total)}
              </span>
              <div className="w-20">
                <Select label="Speed" value={speed} options={speeds} onChange={setSpeed} />
              </div>
              <Check
                checked={skip}
                onChange={(e) => {
                  setSkip(e.target.checked);
                  list.current = shorten(marks.current, e.target.checked ? pause : Infinity);
                  // The same text stays on the screen, at its new time.
                  setAt(list.current[shown.current - 1]?.at ?? 0);
                }}
              >
                Skip idle time
              </Check>
              <a className="az-iconbtn" aria-label="Download" title="Download" href={castAt(id)} download={`${id}.cast`}>
                <Download size={16} />
              </a>
            </>
          ) : (
            !error && <span className="text-soft">Loading…</span>
          )}
        </div>
      </div>
    </Dialog>
  );
}
