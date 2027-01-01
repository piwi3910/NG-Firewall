import { useQueryClient } from "@tanstack/react-query";
import { ExternalLink, SquareTerminal, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useStatus } from "./api";
import { scope } from "./scope";
import { Button, IconButton, Notice } from "./ui";

/** The page with nothing but a terminal. */
export const terminalPage = "/terminal";

const key = "kvguard-terminal-height";
const least = 140;
const tallest = () => Math.max(least, window.innerHeight - 120);

function storedHeight() {
  try {
    return Number(localStorage.getItem(key)) || 320;
  } catch {
    return 320; // the browser refuses storage
  }
}

/** The command line in the window of the browser. `onExit` runs when the user types exit. */
function Screen({ onExit }: { onExit: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const cache = useQueryClient();
  const exit = useRef(onExit);
  exit.current = onExit;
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
      fit.fit();
      term.focus();
      const socket = new WebSocket(`${window.location.protocol === "http:" ? "ws" : "wss"}://${window.location.host}/api/v1/terminal${scope.kind === "firewall" ? `?${new URLSearchParams({ firewall: scope.name })}` : ""}`);
      socket.binaryType = "arraybuffer";
      const send = (data: string | Uint8Array<ArrayBuffer>) => socket.readyState === WebSocket.OPEN && socket.send(data);
      const size = () => send(JSON.stringify({ cols: term.cols, rows: term.rows }));
      let opened = false;
      socket.onopen = () => {
        opened = true;
        size();
      };
      socket.onmessage = (e: MessageEvent<ArrayBuffer | string>) => {
        // The pages show what a command changed.
        if (typeof e.data === "string") void cache.invalidateQueries();
        else term.write(new Uint8Array(e.data));
      };
      socket.onclose = (e) => {
        if (gone) return;
        term.options.disableStdin = true;
        term.options.cursorBlink = false;
        if (e.code === 1000) exit.current();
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
      const resized = new ResizeObserver(() => at.clientHeight > 0 && fit.fit());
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
  }, [round, cache]);
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {lost && (
        <div className="p-2">
          <Notice tone="warn">
            <div className="flex flex-wrap items-center gap-3">
              <span className="flex-1">{lost}</span>
              <Button onClick={() => setRound(round + 1)}>Connect again</Button>
            </div>
          </Notice>
        </div>
      )}
      <div className="min-h-0 flex-1 bg-page py-2 pl-3">
        <div ref={box} data-private className="size-full overflow-hidden border-line-strong bg-page font-mono text-ink" />
      </div>
    </div>
  );
}

const useTitle = () => {
  const own = useStatus().data?.hostname ?? "";
  return scope.kind === "firewall" ? scope.name : own;
};

/** The terminal below every page. */
export function TerminalPanel({ onClose }: { onClose: () => void }) {
  const [height, setHeight] = useState(storedHeight);
  const title = useTitle();
  const resize = useCallback((to: number) => {
    const h = Math.round(Math.min(Math.max(to, least), tallest()));
    setHeight(h);
    try {
      localStorage.setItem(key, String(h));
    } catch {
      // It lasts until the page is loaded again.
    }
  }, []);
  return (
    <section aria-label="Terminal" className="sticky bottom-0 z-20 mt-auto flex flex-col border-t border-line-strong bg-panel shadow-2xl" style={{ height, maxHeight: "calc(100dvh - 120px)" }}>
      <div
        role="separator"
        aria-label="Height of the terminal"
        aria-orientation="horizontal"
        aria-valuenow={height}
        aria-valuemin={least}
        aria-valuemax={tallest()}
        tabIndex={0}
        className="absolute inset-x-0 -top-1 h-2 cursor-row-resize touch-none hover:bg-accent focus-visible:bg-accent"
        onPointerDown={(e) => e.currentTarget.setPointerCapture(e.pointerId)}
        onPointerMove={(e) => e.currentTarget.hasPointerCapture(e.pointerId) && resize(window.innerHeight - e.clientY)}
        onKeyDown={(e) => {
          const d = e.key === "ArrowUp" ? 20 : e.key === "ArrowDown" ? -20 : 0;
          if (!d) return;
          e.preventDefault();
          resize(height + d);
        }}
      />
      <header className="flex items-center gap-2 border-b border-line px-3 py-1">
        <SquareTerminal size={15} aria-hidden className="text-link" />
        <h2 className="min-w-0 flex-1 truncate text-sm font-semibold">Terminal{title && `: ${title}`}</h2>
        <IconButton
          label="Open in a window of its own"
          onClick={() => {
            // It gets the chosen firewall from this one.
            if (window.open(terminalPage, "_blank")) onClose();
          }}
        >
          <ExternalLink size={15} />
        </IconButton>
        <IconButton label="Close the terminal" onClick={onClose}>
          <X size={17} />
        </IconButton>
      </header>
      <Screen onExit={onClose} />
    </section>
  );
}

/** The terminal in a window of its own. */
export function TerminalWindow() {
  const [over, setOver] = useState(false);
  const title = useTitle();
  useEffect(() => {
    const before = document.title;
    document.title = `Terminal${title && `: ${title}`}`;
    return () => {
      document.title = before;
    };
  }, [title]);
  return (
    <main className="flex h-dvh flex-col">
      <h1 className="sr-only">Terminal</h1>
      {over ? (
        <div className="m-auto space-y-3 text-center">
          <p>You left the command line.</p>
          <Button look="main" onClick={() => setOver(false)}>
            Open it again
          </Button>
        </div>
      ) : (
        <Screen
          onExit={() => {
            window.close(); // works if a page opened this window
            setOver(true);
          }}
        />
      )}
    </main>
  );
}
