import { useQueryClient } from "@tanstack/react-query";
import { ExternalLink, SquareTerminal, X } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useStatus } from "./api";
import { Console } from "./console";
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

/** The command line of the firewall. `onExit` runs when the user types exit. */
function Screen({ onExit }: { onExit: () => void }) {
  const cache = useQueryClient();
  return (
    <Console
      address={`/api/v1/terminal${scope.kind === "firewall" ? `?${new URLSearchParams({ firewall: scope.name })}` : ""}`}
      onExit={onExit}
      // The pages show what a command changed.
      onText={() => void cache.invalidateQueries()}
      trouble={(text, again) => (
        <Notice tone="warn">
          <div className="flex flex-wrap items-center gap-3">
            <span className="flex-1">{text}</span>
            <Button onClick={again}>Connect again</Button>
          </div>
        </Notice>
      )}
    />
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
