import { type ReactNode, useEffect, useRef, useState } from "react";
import { socketAt } from "./vnc";

/** What the page can do with a terminal. */
export type Handle = { send: (message: object) => void; size: (columns: number, rows: number) => void };

/**
 * A terminal in the window of the browser, connected to a WebSocket. `onExit` runs when it ends by itself, `onOpen` each time it is connected, `onText`
 * for a message that is not for the screen, and `trouble` shows that the connection is lost. The portal for users has it too, so
 * it knows nothing of the web interface. The terminal of somebody else is `fixed`: it has their size.
 */
export function Console({ address, fixed = false, onExit, onOpen, onText, trouble }: { address: string; fixed?: boolean; onExit: () => void; onOpen?: (term: Handle) => void; onText?: (text: string, term: Handle) => void; trouble: (text: string, again: () => void) => ReactNode }) {
  const box = useRef<HTMLDivElement>(null);
  const latest = useRef({ onExit, onOpen, onText });
  latest.current = { onExit, onOpen, onText };
  const [lost, setLost] = useState("");
  const [round, setRound] = useState(0);
  useEffect(() => {
    const at = box.current!;
    let gone = false;
    let end = () => {};
    setLost("");
    const start = async () => {
      // Only who opens a terminal loads the program for it. The font has to be there before its letters are measured.
      const [{ Terminal }, { FitAddon }] = await Promise.all([import("@xterm/xterm"), import("@xterm/addon-fit"), import("@xterm/xterm/css/xterm.css"), document.fonts.load('13px "Geist Mono"').catch(() => [])]);
      if (gone) return;
      const colors = () => {
        const s = getComputedStyle(at);
        return { background: s.backgroundColor, foreground: s.color, cursor: s.color, cursorAccent: s.backgroundColor, selectionBackground: s.borderTopColor };
      };
      const term = new Terminal({ fontFamily: getComputedStyle(at).fontFamily, fontSize: 13, cursorBlink: !matchMedia("(prefers-reduced-motion: reduce)").matches, scrollback: 5000, theme: colors() });
      const fit = new FitAddon();
      term.loadAddon(fit);
      term.open(at);
      // Letters get smaller until all columns of somebody else fit.
      const shrink = () => (term.options.fontSize = Math.max(6, Math.min(13, Math.floor((at.clientWidth - 16) / term.cols / 0.61), Math.floor(at.clientHeight / term.rows / 1.25))));
      const fill = () => (fixed ? shrink() : fit.fit());
      fill();
      term.focus();
      const socket = new WebSocket(socketAt(address));
      socket.binaryType = "arraybuffer";
      const send = (data: string | Uint8Array<ArrayBuffer>) => socket.readyState === WebSocket.OPEN && socket.send(data);
      const size = () => fixed || send(JSON.stringify({ cols: term.cols, rows: term.rows }));
      const handle: Handle = {
        send: (m) => send(JSON.stringify(m)),
        size: (columns, rows) => {
          term.resize(columns, rows);
          shrink();
        },
      };
      let opened = false;
      socket.onopen = () => {
        opened = true;
        size();
        latest.current.onOpen?.(handle);
      };
      socket.onmessage = (e: MessageEvent<ArrayBuffer | string>) => {
        if (typeof e.data === "string") latest.current.onText?.(e.data, handle);
        else term.write(new Uint8Array(e.data));
      };
      socket.onclose = (e) => {
        if (gone) return;
        term.options.disableStdin = true;
        term.options.cursorBlink = false;
        if (e.code === 1000) latest.current.onExit();
        else setLost(e.reason || (opened ? "The connection to the firewall is lost." : "The terminal cannot be opened. Check your connection to the firewall."));
      };
      term.onResize(size);
      term.onData((text) => {
        const b = new TextEncoder().encode(text);
        for (let i = 0; i < b.length; i += 65536) send(b.slice(i, i + 65536)); // a long text can be pasted
      });
      term.attachCustomKeyEventHandler((e) => {
        const ctrl = e.ctrlKey && !e.altKey && !e.metaKey;
        // The browser pastes, and copies what is selected. Otherwise Ctrl C stops a command.
        if (ctrl && e.code === "KeyV") return false;
        if (ctrl && e.code === "KeyC" && term.hasSelection()) {
          if (e.type === "keydown") setTimeout(() => term.clearSelection());
          return false;
        }
        // Tab completes a word, so this is the way out without a mouse.
        return !(e.key === "Tab" && e.shiftKey);
      });
      const resized = new ResizeObserver(() => at.clientHeight > 0 && fill());
      resized.observe(at);
      const themed = new MutationObserver(() => (term.options.theme = colors()));
      themed.observe(document.documentElement, { attributeFilter: ["data-theme"] });
      end = () => {
        resized.disconnect();
        themed.disconnect();
        socket.close();
        term.dispose();
      };
    };
    start().catch(() => gone || setLost("The terminal cannot be loaded. Load the page again."));
    return () => {
      gone = true;
      end();
    };
  }, [round, address, fixed]);
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {lost && <div className="p-2">{trouble(lost, () => setRound(round + 1))}</div>}
      <div className="min-h-0 flex-1 bg-page py-2 pl-3">
        <div ref={box} data-private className="size-full overflow-hidden border-line-strong bg-page font-mono text-ink" />
      </div>
    </div>
  );
}
